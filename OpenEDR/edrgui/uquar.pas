unit UQuar;

{ ---------------------------------------------------------------------------
  UQuar / TQuarForm - quarantine manager screen (NATIVE Windows UI).
  ---------------------------------------------------------------------------
  Dumb UI shell over Rust FFI (owlyshield_ransom.dll, same folder):
  - owlyshield_quarantine_list    -> items JSON
  - owlyshield_quarantine_restore -> container back to original path
  - owlyshield_quarantine_delete  -> drop container permanently
  - owlyshield_exclusion_list/add/remove (kind 0=path, 1=hash)
  Excluded files are left alone entirely by the engines (no container,
  no delete, no block push). The visual layout is defined in uquar.lfm.
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, Forms, Controls, Graphics, StdCtrls, ComCtrls, Dialogs,
  ExtCtrls, Windows, LCLType, DateUtils, fpjson, jsonparser, UGuiNotify, UAlert, UTheme;

type
  TQListFn = function(ABuf: PByte; ALen: Cardinal): Cardinal; cdecl;
  TQActionFn = function(APath: PWideChar; ALen: Cardinal): Integer; cdecl;
  TQExAddFn = function(AKind: Cardinal; AValue: PWideChar; ALen: Cardinal): Integer; cdecl;
  // owlyshield_quarantine_add(path, path_len, label, label_len): manual
  // quarantine from the GUI. 0 = ok, -1 args, -2 I/O, -3 protected system
  // file, -4 user-excluded.
  TQAddFn = function(APath: PWideChar; APathLen: Cardinal;
    ALabel: PWideChar; ALabelLen: Cardinal): Integer; cdecl;

  { TQuarForm }

  TQuarForm = class(TForm)
  published
    HeaderPnl: TPanel;
    HeaderAccent: TPanel;
    SubtitleLbl: TLabel;
    ItemsSurface: TPanel;
    ActionSurface: TPanel;
    ExclusionsSurface: TPanel;
    ExclActionSurface: TPanel;
    ItemsLbl: TLabel;
    DropHintLbl: TLabel;
    TitleLbl: TLabel;
    ItemsView: TListView;
    RefreshBtn: TButton;
    RestoreBtn: TButton;
    DeleteBtn: TButton;
    AddBtn: TButton;
    ExclLbl: TLabel;
    ExclView: TListView;
    ExclAddBtn: TButton;
    ExclDelBtn: TButton;
    procedure RefreshAll(Sender: TObject);
    procedure AddBtnClick(Sender: TObject);
    procedure FormDropFiles(Sender: TObject; const FileNames: array of String);
    procedure ItemsDrawItem(Sender: TCustomListView; Item: TListItem;
      State: TCustomDrawState; var DefaultDraw: Boolean);
    procedure ExclDrawItem(Sender: TCustomListView; Item: TListItem;
      State: TCustomDrawState; var DefaultDraw: Boolean);
    procedure RestoreBtnClick(Sender: TObject);
    procedure DeleteBtnClick(Sender: TObject);
    procedure ExclAddBtnClick(Sender: TObject);
    procedure ExclDelBtnClick(Sender: TObject);
    procedure FormShowed(Sender: TObject);
    procedure FormDestroy(Sender: TObject);
  private
    FDll: HMODULE;
    FList: TQListFn;
    FRestore: TQActionFn;
    FDelete: TQActionFn;
    FAdd: TQAddFn;
    FExList: TQListFn;
    FExAdd: TQExAddFn;
    FExDel: TQExAddFn;
    FFirstShow: Boolean;
    function LoadEngine: Boolean;
    procedure UnloadEngine;
    function CallJson(AFn: TQListFn; out AJson: string): Boolean;
    procedure RefreshItems;
    procedure RefreshExclusions;
    function QuarantineOne(const APath: string; out AError: string): Boolean;
    procedure QuarantineMany(AFiles: TStrings);
    procedure UpdateActionButtons;
  protected
    procedure CreateParams(var Params: TCreateParams); override;
  public
    constructor Create(AOwner: TComponent); override;
    // Entry used by the Explorer context menu / --quarantine <path>:
    // quarantines one path with the same validation and feedback as the UI.
    procedure QuarantineExternal(const APath: string);
  end;

implementation

{$R *.lfm}

function SetDllDirectoryW(lpPathName: PWideChar): BOOL; stdcall;
  external 'kernel32.dll' name 'SetDllDirectoryW';

{ ---- modern UI helpers (same language as the verdict screen) ------------- }

function RowColorForQuar(AIndex: Integer): TColor;
begin
  // Dark crimson tint keeps quarantined records distinct and readable on dark theme.
  if (AIndex mod 2) = 1 then
    Result := RGBToColor(38, 19, 24)
  else
    Result := RGBToColor(30, 16, 20);
end;

function RowColorForExcl(AIndex: Integer): TColor;
begin
  if (AIndex mod 2) = 1 then
    Result := RGBToColor(20, 26, 36)
  else
    Result := RGBToColor(15, 20, 29);
end;

{ TQuarForm }

procedure TQuarForm.QuarantineExternal(const APath: string);
var
  files: TStringList;
begin
  if not LoadEngine then
  begin
    RefreshAll(nil);
    Exit;
  end;
  files := TStringList.Create;
  try
    files.Add(APath);
    QuarantineMany(files);
  finally
    files.Free;
  end;
end;

constructor TQuarForm.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  ShowInTaskBar := stAlways;
  FFirstShow := True;
  // Drag & drop files straight onto the window to quarantine them.
  AllowDropFiles := True;
  OnDropFiles := @FormDropFiles;
  ApplyDarkTheme(Self, HeaderPnl, HeaderAccent);
  AttachVirusKovLogo(HeaderPnl);
end;

procedure TQuarForm.CreateParams(var Params: TCreateParams);
begin
  inherited CreateParams(Params);
  Params.ExStyle := Params.ExStyle or WS_EX_APPWINDOW;
  Params.WndParent := 0;
end;

function TQuarForm.LoadEngine: Boolean;
var
  DllPath: WideString;
  BaseDir: string;
begin
  Result := Assigned(FList) and Assigned(FRestore) and Assigned(FDelete);
  if Result then
    Exit;
  if FDll = 0 then
  begin
    BaseDir := ExtractFilePath(ParamStr(0));
    // Prefer the DLL right next to edrgui.exe, then the parent/edrgui/bin
    // layout candidates. Also pin the DLL directory so its own dependencies
    // (VC runtime, etc.) resolve from the install folder.
    SetDllDirectoryW(PWideChar(WideString(BaseDir)));
    DllPath := WideString(BaseDir + 'owlyshield_ransom.dll');
    FDll := LoadLibraryW(PWideChar(DllPath));
    if FDll = 0 then
      FDll := LoadLibraryW(PWideChar(WideString(ExcludeTrailingPathDelimiter(BaseDir) + '\..\owlyshield_ransom.dll')));
    if FDll = 0 then
      FDll := LoadLibraryW(PWideChar(WideString('owlyshield_ransom.dll')));
  end;
  if FDll <> 0 then
  begin
    FList := TQListFn(GetProcAddress(FDll, 'owlyshield_quarantine_list'));
    FRestore := TQActionFn(GetProcAddress(FDll, 'owlyshield_quarantine_restore'));
    FDelete := TQActionFn(GetProcAddress(FDll, 'owlyshield_quarantine_delete'));
    FAdd := TQAddFn(GetProcAddress(FDll, 'owlyshield_quarantine_add'));
    FExList := TQListFn(GetProcAddress(FDll, 'owlyshield_exclusion_list'));
    FExAdd := TQExAddFn(GetProcAddress(FDll, 'owlyshield_exclusion_add'));
    FExDel := TQExAddFn(GetProcAddress(FDll, 'owlyshield_exclusion_remove'));
  end;
  // Quarantine list/restore/delete are the required engine exports. The
  // exclusion and manual-add exports are optional: an older DLL that lacks
  // them used to make the whole window claim "Engine unavailable", even
  // though listing/restoring/deleting worked.
  Result := Assigned(FList) and Assigned(FRestore) and Assigned(FDelete);
end;

procedure TQuarForm.UnloadEngine;
begin
  FList := nil;
  FRestore := nil;
  FDelete := nil;
  FAdd := nil;
  FExList := nil;
  FExAdd := nil;
  FExDel := nil;
  if FDll <> 0 then
  begin
    FreeLibrary(FDll);
    FDll := 0;
  end;
end;

function TQuarForm.CallJson(AFn: TQListFn; out AJson: string): Boolean;
var
  need, got: Cardinal;
  buf: PByte;
begin
  Result := False;
  AJson := '';
  if not Assigned(AFn) then
    Exit;
  need := AFn(nil, 0);
  if need = 0 then
  begin
    AJson := '[]';
    Result := True;
    Exit;
  end;
  if need > 32 * 1024 * 1024 then
    Exit;
  GetMem(buf, need + 1);
  try
    got := AFn(buf, need);
    if got = 0 then
      Exit;
    SetString(AJson, PAnsiChar(buf), got);
    Result := True;
  finally
    FreeMem(buf);
  end;
end;

procedure TQuarForm.RefreshItems;
var
  s: string;  j, arr, it, d: TJSONData;
  i: Integer;
  item: TListItem;
begin
  ItemsView.Items.Clear;
  if not CallJson(FList, s) then
    Exit;
  try
    j := GetJSON(s);
  except
    Exit;
  end;
  try
    arr := j;
    if (arr <> nil) and (arr.JSONType <> jtArray) then
      arr := nil;
    if arr = nil then
      Exit;
    ItemsView.Items.BeginUpdate;
    try
      for i := 0 to arr.Count - 1 do
      begin
        it := arr.Items[i];
        item := ItemsView.Items.Add;
        d := it.FindPath('original');
        if d <> nil then
          item.Caption := d.AsString
        else
          item.Caption := '';
        d := it.FindPath('detection');
        if d <> nil then
          item.SubItems.Add(d.AsString)
        else
          item.SubItems.Add('');
        d := it.FindPath('timestamp');
        if (d <> nil) and (d.AsInteger > 0) then
          item.SubItems.Add(DateTimeToStr(UnixToDateTime(d.AsInteger)))
        else
          item.SubItems.Add('');
        d := it.FindPath('size');
        if d <> nil then
          item.SubItems.Add(IntToStr(d.AsInteger) + ' bytes')
        else
          item.SubItems.Add('');
        d := it.FindPath('container');
        if d <> nil then
          item.SubItems.Add(d.AsString)
        else
          item.SubItems.Add('');
      end;
    finally
      ItemsView.Items.EndUpdate;
    end;
  finally
    j.Free;
  end;
end;

procedure TQuarForm.RefreshExclusions;
var
  s: string;
  j, arr, it, d: TJSONData;
  i: Integer;
  item: TListItem;
begin
  ExclView.Items.Clear;
  if not CallJson(FExList, s) then
    Exit;
  try
    j := GetJSON(s);
  except
    Exit;
  end;
  try
    arr := j;
    if (arr <> nil) and (arr.JSONType <> jtArray) then
      arr := nil;
    if arr = nil then
      Exit;
    ExclView.Items.BeginUpdate;
    try
      for i := 0 to arr.Count - 1 do
      begin
        it := arr.Items[i];
        item := ExclView.Items.Add;
        d := it.FindPath('kind');
        if (d <> nil) and (d.AsInteger = 1) then
          item.Caption := 'hash'
        else
          item.Caption := 'path';
        d := it.FindPath('value');
        if d <> nil then
          item.SubItems.Add(d.AsString)
        else
          item.SubItems.Add('');
      end;
    finally
      ExclView.Items.EndUpdate;
    end;
  finally
    j.Free;
  end;
end;

procedure TQuarForm.ItemsDrawItem(Sender: TCustomListView; Item: TListItem;
  State: TCustomDrawState; var DefaultDraw: Boolean);
begin
  // Row tints from the shared dark palette; keep light text legible.
  if (Item <> nil) and not (cdsSelected in State) then
  begin
    Sender.Canvas.Brush.Color := RowColorForQuar(Item.Index);
    Sender.Canvas.Font.Color := VkText;
  end;
end;

procedure TQuarForm.ExclDrawItem(Sender: TCustomListView; Item: TListItem;
  State: TCustomDrawState; var DefaultDraw: Boolean);
begin
  if (Item <> nil) and not (cdsSelected in State) then
  begin
    Sender.Canvas.Brush.Color := RowColorForExcl(Item.Index);
    Sender.Canvas.Font.Color := VkText;
  end;
end;

procedure TQuarForm.UpdateActionButtons;
begin
  if AddBtn <> nil then
    AddBtn.Enabled := LoadEngine and Assigned(FAdd);
  if ExclAddBtn <> nil then
    ExclAddBtn.Enabled := LoadEngine and Assigned(FExAdd);
  if ExclDelBtn <> nil then
    ExclDelBtn.Enabled := LoadEngine and Assigned(FExDel);
end;

procedure TQuarForm.RefreshAll(Sender: TObject);
begin
  if not LoadEngine then
  begin
    TAlertForm.ShowAlert('Quarantine',
      'Engine unavailable (owlyshield_ransom.dll could not be loaded from ' +
      ExtractFilePath(ParamStr(0)) + ').', asCritical, 5000);
    UpdateActionButtons;
    Exit;
  end;
  RefreshItems;
  if Assigned(FExList) then
    RefreshExclusions;
  UpdateActionButtons;
end;

// Called from the Add File... picker and from drag & drop. Returns False and
// fills AError with the reason (permissions/locked file/system file/...).
function TQuarForm.QuarantineOne(const APath: string; out AError: string): Boolean;
var
  full: string;
  pathW, labelW: WideString;
  res: Integer;
  lower: string;
  base: string;
begin
  Result := False;
  AError := '';
  if not LoadEngine then
  begin
    AError := 'Quarantine engine unavailable (owlyshield_ransom.dll).';
    Exit;
  end;
  if not Assigned(FAdd) then
  begin
    AError := 'This owlyshield_ransom.dll does not support manual quarantine. Update the agent.';
    Exit;
  end;
  if not FileExists(APath) then
  begin
    AError := 'File not found: ' + APath;
    Exit;
  end;
  full := ExpandFileName(APath);
  lower := LowerCase(full);
  base := ExtractFileName(lower);
  // Confirmation warning for critical Windows files (System32/SysWOW64 or
  // the shell/session processes). Declining or a critical process is refused.
  if ((Pos('\windows\system32\', lower) > 0) or
      (Pos('\windows\syswow64\', lower) > 0) or
      (base = 'explorer.exe') or (base = 'winlogon.exe') or
      (base = 'userinit.exe') or (base = 'lsass.exe') or
      (base = 'services.exe') or (base = 'svchost.exe') or
      (base = 'smss.exe') or (base = 'csrss.exe') or (base = 'dwm.exe')) then
  begin
    AError := 'Refused: protected Windows system file (' + full + ').';
    Exit;
  end;
  pathW := WideString(UTF8Decode(full));
  labelW := WideString('Manual Quarantine');
  res := FAdd(PWideChar(pathW), Cardinal(Length(pathW)),
    PWideChar(labelW), Cardinal(Length(labelW)));
  case res of
    0: Result := True;
    -3: AError := 'Refused: protected Windows system file.';
    -4: AError := 'File is on the trusted exclusions list; remove the exclusion first.';
    -5: AError := 'Static engine did not confirm this file as malicious; manual quarantine was refused.';
    -2: AError := 'Could not quarantine (file is locked, permission denied, or I/O error): ' + full;
  else
    AError := 'Quarantine failed (error code ' + IntToStr(res) + '): ' + full;
  end;
end;

procedure TQuarForm.QuarantineMany(AFiles: TStrings);
var
  i, ok: Integer;
  err, firstErr: string;
  item: string;
begin
  ok := 0;
  firstErr := '';
  for i := 0 to AFiles.Count - 1 do
  begin
    item := Trim(AFiles[i]);
    if (item = '') or DirectoryExists(item) then
      Continue;
    if QuarantineOne(item, err) then
      Inc(ok)
    else if firstErr = '' then
      firstErr := err;
  end;
  RefreshItems;
  if ok > 0 then
    TAlertForm.ShowAlert('Quarantine', IntToStr(ok) + ' file(s) manually quarantined.', asSuccess, 4000)
  else if firstErr <> '' then
    TAlertForm.ShowAlert('Manual quarantine failed', firstErr, asCritical, 6000)
  else
    TAlertForm.ShowAlert('Quarantine', 'No files were selected.', asWarning, 3000);
end;

procedure TQuarForm.AddBtnClick(Sender: TObject);
var
  dlg: TOpenDialog;
  files: TStringList;
  i: Integer;
begin
  if not LoadEngine then
  begin
    RefreshAll(Sender);
    Exit;
  end;
  if not Assigned(FAdd) then
  begin
    TAlertForm.ShowAlert('Manual quarantine',
      'This engine DLL does not support manual quarantine. Update the agent.',
      asCritical, 5000);
    Exit;
  end;
  dlg := TOpenDialog.Create(Self);
  files := TStringList.Create;
  try
    dlg.Title := 'Quarantine File';
    dlg.Options := dlg.Options + [ofAllowMultiSelect, ofFileMustExist, ofPathMustExist];
    dlg.Filter := 'All files (*.*)|*.*';
    if dlg.Execute then
    begin
      files.Assign(dlg.Files);
      if (files.Count = 0) and (dlg.FileName <> '') then
        files.Add(dlg.FileName);
      QuarantineMany(files);
    end;
  finally
    files.Free;
    dlg.Free;
  end;
end;

procedure TQuarForm.FormDropFiles(Sender: TObject; const FileNames: array of String);
var
  files: TStringList;
  i: Integer;
begin
  if Length(FileNames) = 0 then
    Exit;
  if not LoadEngine then
  begin
    RefreshAll(Sender);
    Exit;
  end;
  files := TStringList.Create;
  try
    for i := Low(FileNames) to High(FileNames) do
      files.Add(FileNames[i]);
    QuarantineMany(files);
  finally
    files.Free;
  end;
end;

function QuarAction(AFn: TQActionFn; const AContainer: WideString): Boolean;
begin
  Result := False;
  if not Assigned(AFn) then
    Exit;
  Result := AFn(PWideChar(AContainer), Cardinal(Length(AContainer))) = 0;
end;

procedure TQuarForm.RestoreBtnClick(Sender: TObject);
var
  i, n: Integer;
  c: WideString;
begin
  if not LoadEngine then
    Exit;
  n := 0;
  for i := 0 to ItemsView.Items.Count - 1 do
  begin
    if not ItemsView.Items[i].Selected then
      Continue;
    if ItemsView.Items[i].SubItems.Count < 4 then
      Continue;
    c := WideString(UTF8Decode(ItemsView.Items[i].SubItems[3]));
    if QuarAction(FRestore, c) then
      Inc(n);
  end;
  TAlertForm.ShowAlert('Quarantine', IntToStr(n) + ' item(s) restored.',
    asSuccess, 4000);
  RefreshItems;
end;

procedure TQuarForm.DeleteBtnClick(Sender: TObject);
var
  i, n: Integer;
  c: WideString;
begin
  if not LoadEngine then
    Exit;
  n := 0;
  for i := 0 to ItemsView.Items.Count - 1 do
  begin
    if not ItemsView.Items[i].Selected then
      Continue;
    if ItemsView.Items[i].SubItems.Count < 4 then
      Continue;
    c := WideString(UTF8Decode(ItemsView.Items[i].SubItems[3]));
    if QuarAction(FDelete, c) then
      Inc(n);
  end;
  TAlertForm.ShowAlert('Quarantine', IntToStr(n) + ' item(s) deleted.',
    asSuccess, 4000);
  RefreshItems;
end;

procedure TQuarForm.ExclAddBtnClick(Sender: TObject);
var
  i, n: Integer;
  fp, fh: WideString;
begin
  if not LoadEngine then
    Exit;
  n := 0;
  for i := 0 to ItemsView.Items.Count - 1 do
  begin
    if not ItemsView.Items[i].Selected then
      Continue;
    fp := WideString(UTF8Decode(ItemsView.Items[i].Caption));
    if (fp <> '') and (FExAdd(0, PWideChar(fp), Cardinal(Length(fp))) = 0) then
      Inc(n);
  end;
  TAlertForm.ShowAlert('Exclusions', IntToStr(n) + ' path(s) excluded.',
    asSuccess, 4000);
  RefreshExclusions;
end;

procedure TQuarForm.ExclDelBtnClick(Sender: TObject);
var
  i, n, k: Integer;
  v: WideString;
begin
  if not LoadEngine then
    Exit;
  n := 0;
  for i := 0 to ExclView.Items.Count - 1 do
  begin
    if not ExclView.Items[i].Selected then
      Continue;
    if ExclView.Items[i].SubItems.Count < 1 then
      Continue;
    if ExclView.Items[i].Caption = 'hash' then
      k := 1
    else
      k := 0;
    v := WideString(UTF8Decode(ExclView.Items[i].SubItems[0]));
    if (v <> '') and (FExDel(k, PWideChar(v), Cardinal(Length(v))) = 0) then
      Inc(n);
  end;
  TAlertForm.ShowAlert('Exclusions', IntToStr(n) + ' exclusion(s) removed.',
    asSuccess, 4000);
  RefreshExclusions;
end;

procedure TQuarForm.FormShowed(Sender: TObject);
begin
  SetWindowLong(Handle, GWL_EXSTYLE, GetWindowLong(Handle, GWL_EXSTYLE) or WS_EX_APPWINDOW);
  SetWindowLongPtrW(Handle, GWL_HWNDPARENT, 0);
  if not FFirstShow then
    Exit;
  FFirstShow := False;
  RefreshAll(Sender);
end;

procedure TQuarForm.FormDestroy(Sender: TObject);
begin
  UnloadEngine;
end;

end.
