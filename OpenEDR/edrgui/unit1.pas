unit Unit1;

{ ---------------------------------------------------------------------------
  Unit1 / TForm1  -  HydraDragon EDR Agent Controller (system tray)
  ---------------------------------------------------------------------------
  This form is never visible (Visible=False, ShowInTaskBar=stNever).
  Its only job is to show an icon in the system tray with a right-click
  menu and to run edrsvc.exe with "start" / "stop" / "install" /
  "uninstall" arguments. Status changes and errors are shown as "toasts"
  via UAlert; no persistent window is opened.
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, Forms, Controls, Graphics, Dialogs, ExtCtrls, Menus, LCLIntf,
  Windows, fpjson, jsonparser,
  USvcControl, UAlert, UGuiNotify, UHipPipe, UQuar, URep, UScan, UHub, UWidget, UUpdate;

type

  { TForm1 }

  TForm1 = class(TForm)
    MenuAllowUnload: TMenuItem;
    MenuExit: TMenuItem;
    MenuInstall: TMenuItem;
    MenuUninstall: TMenuItem;
    MenuRestart: TMenuItem;
    MenuStart: TMenuItem;
    MenuStatus: TMenuItem;
    MenuStop: TMenuItem;
    N1: TMenuItem;
    N2: TMenuItem;
    N3: TMenuItem;
    PopupMenu1: TPopupMenu;
    Timer1: TTimer;
    TrayIcon1: TTrayIcon;
    MenuPauseResume: TMenuItem;
    MenuMitmToggle: TMenuItem;
    MenuCloudWaitToggle: TMenuItem;
    MenuZeroTrust: TMenuItem;
    MenuEnableCloudToggle: TMenuItem;
    MenuCloudFirstToggle: TMenuItem;
    MenuOpenHub: TMenuItem;
    MenuQuarantine: TMenuItem;
    MenuScanner: TMenuItem;
    MenuReputation: TMenuItem;
    MenuCheckUpdates: TMenuItem;
    MenuAddBypassHost: TMenuItem;
    MenuWebConsole: TMenuItem;
    MenuPairConsole: TMenuItem;
    procedure FormCreate(Sender: TObject);
    procedure FormDestroy(Sender: TObject);
    procedure MenuExitClick(Sender: TObject);
    procedure MenuInstallClick(Sender: TObject);
    procedure MenuRestartClick(Sender: TObject);
    procedure MenuStartClick(Sender: TObject);
    procedure MenuStopClick(Sender: TObject);
    procedure MenuUninstallClick(Sender: TObject);
    procedure MenuAllowUnloadClick(Sender: TObject);
    procedure MenuPauseResumeClick(Sender: TObject);
    procedure MenuMitmToggleClick(Sender: TObject);
    procedure MenuCloudWaitToggleClick(Sender: TObject);
    procedure MenuZeroTrustClick(Sender: TObject);
    procedure MenuEnableCloudToggleClick(Sender: TObject);
    procedure MenuCloudFirstToggleClick(Sender: TObject);
    procedure MenuOpenHubClick(Sender: TObject);
    procedure HubFormClosed(Sender: TObject; var CloseAction: TCloseAction);
    procedure MenuQuarantineClick(Sender: TObject);
    procedure QuarFormClosed(Sender: TObject; var CloseAction: TCloseAction);
    procedure MenuScannerClick(Sender: TObject);
    procedure ScanFormClosed(Sender: TObject; var CloseAction: TCloseAction);
    procedure MenuReputationClick(Sender: TObject);
    procedure RepFormClosed(Sender: TObject; var CloseAction: TCloseAction);
    procedure MenuCheckUpdatesClick(Sender: TObject);
    procedure MenuAddBypassHostClick(Sender: TObject);
    procedure MenuWebConsoleClick(Sender: TObject);
    procedure MenuPairConsoleClick(Sender: TObject);
    procedure Timer1Timer(Sender: TObject);
    procedure TrayIcon1DblClick(Sender: TObject);
  private
    FAgentExePath: string;
    FLastState: TSvcState;
    FBusy: Boolean;
    FRestartPending: Boolean;
    FNotifier: TGuiNotifierThread;
    FHiPPipe: THipPipeListener;
    FProtectionPaused: Boolean;
    FMitmEnabled: Boolean;
    FCloudWaitEnabled: Boolean;
    FZeroTrustEnabled: Boolean;
    FEnableCloudEnabled: Boolean;
    FCloudFirstEnabled: Boolean;
    FStartupQuarantine: string;
    FStartupScan: string;
    FHubForm: THubForm;
    FWidgetForm: TWidgetForm;
    FQuarForm: TQuarForm;
    FScanForm: TScanForm;
    FRepForm: TRepForm;
    FBehaviorLogs: TStringList;
    FMLPredictions: TStringList;
    FRecentAlerts: TStringList;
    // Automatic updates (UUpdate): periodic check, and the update found last.
    FUpdateTimer: TTimer;
    FUpdateChecking: Boolean;
    FUpdateManual: Boolean;
    FUpdatePending: Boolean;
    FNotifiedUpdateTag: string;
    FPendingUpdate: TUpdateInfo;
    procedure StartUpdateCheck(AManual: Boolean);
    procedure UpdateTimerTick(Sender: TObject);
    procedure OnUpdateDone(Sender: TObject; AResult: TUpdateResult;
      const AInfo: TUpdateInfo);
    procedure OfferUpdateInstall;
    function ReadProtectionPaused: Boolean;
    procedure WriteProtectionPaused(APaused: Boolean);
    procedure SetPauseCaption(APaused: Boolean);
    function ReadMitmEnabled: Boolean;
    procedure WriteMitmEnabled(AEnabled: Boolean);
    procedure SetMitmCaption(AEnabled: Boolean);
    function ReadCloudWaitEnabled: Boolean;
    procedure WriteCloudWaitEnabled(AEnabled: Boolean);
    procedure SetCloudWaitCaption(AEnabled: Boolean);
    function ReadZeroTrustEnabled: Boolean;
    procedure WriteZeroTrustEnabled(AEnabled: Boolean);
    procedure SetZeroTrustCaption(AEnabled: Boolean);
    function ReadEnableCloudEnabled: Boolean;
    procedure WriteEnableCloudEnabled(AEnabled: Boolean);
    procedure SetEnableCloudCaption(AEnabled: Boolean);
    function ReadCloudFirstEnabled: Boolean;
    procedure WriteCloudFirstEnabled(AEnabled: Boolean);
    procedure SetCloudFirstCaption(AEnabled: Boolean);
    procedure RunCommand(ACmd: TSvcCommand);
    procedure OnCommandDone(Sender: TObject; Cmd: TSvcCommand;
      Success: Boolean; ExitCode: DWORD; const Output: string);
    procedure OnNotifierDetections(Sender: TObject;
      const Detections: TDetInfoArray);
    procedure OnHipMessage(Sender: TObject; const AKind, AText: string);
    procedure RefreshStatus(AShowChangeAlert: Boolean);
    procedure UpdateHubStatus(AState: TSvcState);
    procedure UpdateMenuEnabled(AState: TSvcState);
    procedure LoadStateIcon(const AFileNameNoExt: string);
    procedure LoadAgentIcon;
  public

  end;

var
  Form1: TForm1;

implementation

{$R *.lfm}

{ TForm1 }

procedure TForm1.FormCreate(Sender: TObject);
begin
  // This window must never be visible; the app is managed entirely from
  // the tray icon
  Visible := False;
  ShowInTaskBar := stNever;
  BorderStyle := bsNone;

  FAgentExePath := ResolveAgentExePath;
  FBusy := False;
  FRestartPending := False;
  FLastState := ssUnknown;

  TrayIcon1.Hint := 'HydraDragon EDR Agent';
  LoadAgentIcon;          // base icon from edrsvc.exe
  LoadStateIcon('off');   // overrides it if icons\off.ico exists
  if TrayIcon1.Icon.Empty and (Application.Icon <> nil) and
     not Application.Icon.Empty then
    TrayIcon1.Icon.Assign(Application.Icon);
  TrayIcon1.Show;

  // Explorer context menu: edrgui.exe --quarantine "<path>" | --scan "<path>"
  FStartupQuarantine := '';
  FStartupScan := '';
  if (ParamCount >= 2) and (LowerCase(ParamStr(1)) = '--quarantine') then
  begin
    FStartupQuarantine := ParamStr(2);
    ShowInTaskBar := stAlways;
    Visible := True;
  end
  else if (ParamCount >= 2) and (LowerCase(ParamStr(1)) = '--scan') then
  begin
    FStartupScan := ParamStr(2);
    ShowInTaskBar := stAlways;
    Visible := True;
  end;

  RefreshStatus(False);
  if (FStartupQuarantine <> '') or (FStartupScan <> '') then
    Timer1.Interval := 300
  else
    Timer1.Interval := 4000;
  Timer1.Enabled := True;

  // Unified dashboard entry: one window that shows status and opens the
  // Scanner / Quarantine / File Reputation tools and protection toggles.
  MenuOpenHub := TMenuItem.Create(Self);
  MenuOpenHub.Caption := 'Open HydraDragon Dashboard...';
  MenuOpenHub.OnClick := @MenuOpenHubClick;
  PopupMenu1.Items.Insert(0, MenuOpenHub);

  // Pause/Resume Protection toggle (writes HKLM\SOFTWARE\Owlyshield!
  // PROTECTION_PAUSED; the agent picks it up within ~2 seconds).
  MenuPauseResume := TMenuItem.Create(Self);
  MenuPauseResume.OnClick := @MenuPauseResumeClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuStatus) + 1,
    MenuPauseResume);
  SetPauseCaption(ReadProtectionPaused);

  // MITM interception toggle (firewall TLS proxy auto_start via
  // setMitmEnabled/getMitmStatus JSON-RPC; the engine applies it live and
  // persists it to both settings files).
  MenuMitmToggle := TMenuItem.Create(Self);
  MenuMitmToggle.OnClick := @MenuMitmToggleClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuPauseResume) + 1,
    MenuMitmToggle);
  FMitmEnabled := True;
  SetMitmCaption(ReadMitmEnabled);

  // Cloud Wait Mode toggle (Hold briefly for cloud verdict, then allow unknown without cutting connection)
  MenuCloudWaitToggle := TMenuItem.Create(Self);
  MenuCloudWaitToggle.OnClick := @MenuCloudWaitToggleClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuMitmToggle) + 1,
    MenuCloudWaitToggle);
  FCloudWaitEnabled := True;
  SetCloudWaitCaption(ReadCloudWaitEnabled);

  // Zero Trust / Lockdown Mode toggle (ZwSuspendProcess for unknown executables)
  MenuZeroTrust := TMenuItem.Create(Self);
  MenuZeroTrust.OnClick := @MenuZeroTrustClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuMitmToggle) + 1,
    MenuZeroTrust);
  FZeroTrustEnabled := False;
  SetZeroTrustCaption(ReadZeroTrustEnabled);

  // Enable Cloud Reputation toggle (Allow running openedr_static offline without cloud)
  MenuEnableCloudToggle := TMenuItem.Create(Self);
  MenuEnableCloudToggle.OnClick := @MenuEnableCloudToggleClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuZeroTrust) + 1,
    MenuEnableCloudToggle);
  FEnableCloudEnabled := True;
  SetEnableCloudCaption(ReadEnableCloudEnabled);

  // Cloud-First Scanner Mode toggle (Prefer Cloud FLS before static engine for executables)
  MenuCloudFirstToggle := TMenuItem.Create(Self);
  MenuCloudFirstToggle.OnClick := @MenuCloudFirstToggleClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuEnableCloudToggle) + 1,
    MenuCloudFirstToggle);
  FCloudFirstEnabled := True;
  SetCloudFirstCaption(ReadCloudFirstEnabled);

  // Quarantine manager screen (list/restore/delete + exclusions).
  MenuQuarantine := TMenuItem.Create(Self);
  MenuQuarantine.Caption := 'Quarantine...';
  MenuQuarantine.OnClick := @MenuQuarantineClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuCloudFirstToggle) + 1,
    MenuQuarantine);

  // On-demand Scanner screen (files / registry targets).
  MenuScanner := TMenuItem.Create(Self);
  MenuScanner.Caption := 'Scanner...';
  MenuScanner.OnClick := @MenuScannerClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuQuarantine) + 1,
    MenuScanner);

  // File reputation screen (cloud verdicts, display only).
  MenuReputation := TMenuItem.Create(Self);
  MenuReputation.Caption := 'File Reputation...';
  MenuReputation.OnClick := @MenuReputationClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuScanner) + 1,
    MenuReputation);

  // Updates: update.msi of the latest GitHub release (UUpdate). Checked
  // shortly after start and then periodically; this item checks now, or installs
  // the update a check found.
  MenuCheckUpdates := TMenuItem.Create(Self);
  MenuCheckUpdates.Caption := 'Check for updates';
  MenuCheckUpdates.OnClick := @MenuCheckUpdatesClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuReputation) + 1,
    MenuCheckUpdates);
  FUpdateTimer := TTimer.Create(Self);
  FUpdateTimer.Interval := 10 * 1000;          // first check shortly after start
  FUpdateTimer.OnTimer := @UpdateTimerTick;
  FUpdateTimer.Enabled := True;

  // Adds a host to the TLS proxy bypass list (tls_proxy.bypass_hosts) through
  // the addMitmBypassHost JSON-RPC. Created last so that it sits directly
  // under the MITM toggle.
  MenuAddBypassHost := TMenuItem.Create(Self);
  MenuAddBypassHost.Caption := 'Add MITM bypass host...';
  MenuAddBypassHost.OnClick := @MenuAddBypassHostClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuMitmToggle) + 1,
    MenuAddBypassHost);

  MenuWebConsole := TMenuItem.Create(Self);
  MenuWebConsole.Caption := 'Web Management Console (viruskov.com)...';
  MenuWebConsole.OnClick := @MenuWebConsoleClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuCheckUpdates) + 1,
    MenuWebConsole);

  MenuPairConsole := TMenuItem.Create(Self);
  MenuPairConsole.Caption := 'Pair with Web Console (Public Key)...';
  MenuPairConsole.OnClick := @MenuPairConsoleClick;
  PopupMenu1.Items.Insert(PopupMenu1.Items.IndexOf(MenuWebConsole) + 1,
    MenuPairConsole);

  // Self-Protection was declared in unit1.lfm as a permanently disabled
  // placeholder. Make it clickable and explain how kernel self-protection
  // works instead of showing a dead greyed-out row.
  if MenuAllowUnload <> nil then
  begin
    MenuAllowUnload.Enabled := True;
    MenuAllowUnload.OnClick := @MenuAllowUnloadClick;
  end;

  FBehaviorLogs := TStringList.Create;
  FMLPredictions := TStringList.Create;
  FRecentAlerts := TStringList.Create;

  FNotifier := TGuiNotifierThread.Create(@OnNotifierDetections);
  FHiPPipe := THipPipeListener.Create(@OnHipMessage);

  // COMODO-style floating VIRUSKOV widget at top-right of the desktop
  FWidgetForm := TWidgetForm.Create(Self);
  FWidgetForm.PopupMenu := PopupMenu1;
  FWidgetForm.OnOpenHub := @MenuOpenHubClick;
  FWidgetForm.ShowNoActivate;
  UpdateHubStatus(FLastState);
end;

procedure TForm1.FormDestroy(Sender: TObject);
begin
  // An update check still running must not call back into this freed form.
  if FWidgetForm <> nil then
  begin
    FWidgetForm.Free;
    FWidgetForm := nil;
  end;
  if FHubForm <> nil then
  begin
    FHubForm.OnClose := nil;
    FHubForm.Free;
    FHubForm := nil;
  end;
  if FUpdateTimer <> nil then
    FUpdateTimer.Enabled := False;
  DetachUpdateCallbacks;
  if FRecentAlerts <> nil then
  begin
    FRecentAlerts.Free;
    FRecentAlerts := nil;
  end;
  if FMLPredictions <> nil then
  begin
    FMLPredictions.Free;
    FMLPredictions := nil;
  end;
  if FBehaviorLogs <> nil then
  begin
    FBehaviorLogs.Free;
    FBehaviorLogs := nil;
  end;
  if FNotifier <> nil then
  begin
    FNotifier.Terminate;
    FNotifier := nil;
  end;
  if FHiPPipe <> nil then
  begin
    FHiPPipe.Terminate;
    FHiPPipe := nil;
  end;
end;

// Loads one of icons\ok.ico / warn.ico / error.ico / busy.ico / off.ico
// into the tray icon (if missing, the current icon stays).
// You can place your own HydraDragon logo in the icons\ folder with these
// names.
procedure TForm1.LoadStateIcon(const AFileNameNoExt: string);
var
  sPath: string;
begin
  sPath := ExtractFilePath(ParamStr(0)) + 'icons' + PathDelim +
    AFileNameNoExt + '.ico';
  if FileExists(sPath) then
  begin
    try
      TrayIcon1.Icon.LoadFromFile(sPath);
    except
      // silently ignore: a corrupt/unsupported icon file must not stop the app
    end;
  end;
end;

const
  SHELL32_DLL = 'shell32.dll';
  GUI_ICON_FILE = 'edrgui.ico';

function ExtractIconW(hInst: HINST; lpszExeFileName: PWideChar;
  nIconIndex: UINT): QWord; stdcall; external SHELL32_DLL name 'ExtractIconW';

// Loads the base tray/application icon. Prefers the standalone edrgui.ico
// shipped next to the exe; falls back to the icon embedded in edrsvc.exe.
// Called once at startup; LoadStateIcon() may later override it with a
// custom icons\*.ico file.
procedure TForm1.LoadAgentIcon;
var
  IconFile: string;
  hIcon: QWord;
  TmpIcon: TIcon;
begin
  IconFile := ExtractFilePath(ParamStr(0)) + GUI_ICON_FILE;

  if FileExists(IconFile) then
  begin
    TmpIcon := TIcon.Create;
    try
      TmpIcon.LoadFromFile(IconFile);
      TrayIcon1.Icon.Assign(TmpIcon);
      if (Application.Icon <> nil) and not Application.Icon.Empty then
        Application.Icon.Assign(TmpIcon);
    finally
      TmpIcon.Free;
    end;
    Exit;
  end;

  if not FileExists(FAgentExePath) then
    Exit;

  hIcon := ExtractIconW(0, PWideChar(UnicodeString(FAgentExePath)), 0);
  if hIcon = 0 then
    Exit;

  TmpIcon := TIcon.Create;
  try
    // TIcon takes ownership of the extracted handle and frees it via
    // DestroyIcon when TmpIcon is freed.
    TmpIcon.Handle := hIcon;
    TrayIcon1.Icon.Assign(TmpIcon);
    if (Application.Icon <> nil) and not Application.Icon.Empty then
      Application.Icon.Assign(TmpIcon);
  finally
    TmpIcon.Free;
  end;
end;

procedure TForm1.UpdateMenuEnabled(AState: TSvcState);
var
  fInstalled: Boolean;
begin
  fInstalled := AState <> ssNotInstalled;

  MenuStart.Enabled := (not FBusy) and fInstalled and
    (AState in [ssStopped, ssPaused]);
  MenuStop.Enabled := (not FBusy) and fInstalled and
    (AState in [ssRunning, ssStartPending, ssContinuePending]);
  MenuRestart.Enabled := (not FBusy) and fInstalled and
    (AState = ssRunning);
  MenuInstall.Enabled := (not FBusy) and (not fInstalled);
  MenuUninstall.Enabled := (not FBusy) and fInstalled;
end;

procedure TForm1.RefreshStatus(AShowChangeAlert: Boolean);
var
  NewState: TSvcState;
  WasRunning: Boolean;
begin
  NewState := GetServiceState(EDR_SERVICE_NAME);

  if AShowChangeAlert and (NewState <> FLastState) then
  begin
    WasRunning := FLastState in [ssRunning, ssStartPending, ssContinuePending];
    if WasRunning and (NewState = ssStopped) and (not FBusy) then
      TAlertForm.ShowAlert('EDR service stopped',
        'The HydraDragon EDR agent stopped unexpectedly. Your system may ' +
        'currently be unprotected.', asCritical, 0)
    else if (FLastState = ssNotInstalled) and (NewState = ssStopped) then
      TAlertForm.ShowAlert('Service installed',
        'The HydraDragon EDR agent was installed successfully.', asSuccess, 5000);
  end;

  FLastState := NewState;
  TrayIcon1.Hint := 'HydraDragon EDR Agent' + LineEnding +
    'Status: ' + SvcStateToStr(NewState);
  MenuStatus.Caption := 'Status: ' + SvcStateToStr(NewState);

  case NewState of
    ssRunning:                              LoadStateIcon('ok');
    ssStopped, ssPaused:                    LoadStateIcon('off');
    ssNotInstalled:                         LoadStateIcon('off');
    ssStartPending, ssStopPending,
    ssContinuePending, ssPausePending:      LoadStateIcon('busy');
  else
    LoadStateIcon('warn');
  end;

  // Reflect the protection-pause toggle on top of the service state.
  if ReadProtectionPaused then
  begin
    LoadStateIcon('off');
    TrayIcon1.Hint := TrayIcon1.Hint + LineEnding + 'Protection: PAUSED';
  end;
  if FUpdatePending then
    TrayIcon1.Hint := TrayIcon1.Hint + LineEnding +
      'Update available: ' + FPendingUpdate.Tag;
  SetPauseCaption(ReadProtectionPaused);

  // Only query engine RPC status if the service is actively running
  if NewState = ssRunning then
  begin
    SetMitmCaption(ReadMitmEnabled);
    SetCloudWaitCaption(ReadCloudWaitEnabled);
    SetZeroTrustCaption(ReadZeroTrustEnabled);
    SetEnableCloudCaption(ReadEnableCloudEnabled);
    SetCloudFirstCaption(ReadCloudFirstEnabled);
  end;

  UpdateMenuEnabled(NewState);
  UpdateHubStatus(NewState);
end;

procedure TForm1.UpdateHubStatus(AState: TSvcState);
var
  sProt, sMitm, sCloud: string;
  wState: Integer;
begin
  if ReadProtectionPaused then
    sProt := 'PAUSED'
  else
    sProt := 'Active';
  if FMitmEnabled then
    sMitm := 'ENABLED'
  else
    sMitm := 'Disabled';
  if FCloudWaitEnabled then
    sCloud := 'ENABLED'
  else
    sCloud := 'Disabled';
  if FWidgetForm <> nil then
  begin
    if sProt = 'PAUSED' then
      wState := 2
    else if (AState = ssStopped) or (AState = ssNotInstalled) then
      wState := 3
    else if AState = ssRunning then
      wState := 1
    else
      wState := 0;
    FWidgetForm.SetProtectionStatus(
      wState,
      'HydraDragon EDR - ' + SvcStateToStr(AState) + ' (' + sProt + ')'
    );
  end;
  if FHubForm <> nil then
    FHubForm.SetStatus(SvcStateToStr(AState), sProt, sMitm, sCloud);
end;

procedure TForm1.Timer1Timer(Sender: TObject);
var
  pending: string;
begin
  if FStartupQuarantine <> '' then
  begin
    pending := FStartupQuarantine;
    FStartupQuarantine := '';
    MenuQuarantineClick(nil);
    if FQuarForm <> nil then
    begin
      FQuarForm.Show;
      FQuarForm.BringToFront;
      FQuarForm.QuarantineExternal(pending);
    end;
  end;
  if FStartupScan <> '' then
  begin
    pending := FStartupScan;
    FStartupScan := '';
    MenuScannerClick(nil);
    if FScanForm <> nil then
    begin
      FScanForm.Show;
      FScanForm.BringToFront;
      FScanForm.ScanExternal(pending);
    end;
  end;
  if Timer1.Interval <> 4000 then
    Timer1.Interval := 4000;
  RefreshStatus(True);
end;

procedure TForm1.TrayIcon1DblClick(Sender: TObject);
var
  StatusMsg: string;
begin
  // Double-click opens the unified dashboard; if the hub cannot be created
  // (e.g. resource failure) fall back to the status toast.
  try
    MenuOpenHubClick(Sender);
    Exit;
  except
  end;
  StatusMsg := 'Current status: ' + SvcStateToStr(FLastState);
  if FUpdatePending then
    StatusMsg := StatusMsg + LineEnding +
      'Update available: ' + FPendingUpdate.Tag + ' (use "Install update" in the tray menu)';
  TAlertForm.ShowAlert('HydraDragon EDR Agent', StatusMsg, asInfo, 4000);
end;

// Runs on the main thread (via Synchronize) whenever the notifier thread
// pulls new detection events from the edrsvc RPC server.
procedure TForm1.OnNotifierDetections(Sender: TObject;
  const Detections: TDetInfoArray);
var
  sMsg, sTitle: string;
  i, idx: Integer;
  sKey, sEntry: string;
  Sev: TAlertSeverity;
begin
  if Length(Detections) = 0 then
    Exit;

  // Record each detection into behavior history by image path
  if FBehaviorLogs <> nil then
  begin
    for i := 0 to High(Detections) do
    begin
      if Detections[i].ImagePath <> '' then
      begin
        sKey := LowerCase(Detections[i].ImagePath);
        sEntry := FormatDateTime('hh:nn:ss', Now) + ' - ' + Detections[i].EventType;
        if Detections[i].Title <> '' then
          sEntry := sEntry + ' (' + Detections[i].Title + ')';
        if Detections[i].AttackChain <> '' then
          sEntry := sEntry + ' [Chain: ' + Detections[i].AttackChain + ']';

        idx := FBehaviorLogs.IndexOfName(sKey);
        if idx = -1 then
          FBehaviorLogs.Add(sKey + '=' + sEntry)
        else
          FBehaviorLogs[idx] := sKey + '=' + FBehaviorLogs.ValueFromIndex[idx] + LineEnding + sEntry;
      end;
    end;
  end;

  sTitle := Trim(Detections[0].Title);
  if sTitle = '' then
    sTitle := Detections[0].EventType;

  sMsg := '';
  Sev := asInfo;
  for i := 0 to High(Detections) do
  begin
    if Pos('MLE_', Detections[i].EventType) = 1 then
      Sev := asCritical
    else if (Detections[i].FlsVerdict = 2) or (Detections[i].Verdict = 2) then
      Sev := asCritical;
      
    if sMsg <> '' then
      sMsg := sMsg + LineEnding;
    if Detections[i].Title <> '' then
      sMsg := sMsg + Detections[i].Title + ': '
    else if Detections[i].EventType <> '' then
      sMsg := sMsg + Detections[i].EventType + ': ';
    if Detections[i].ImagePath <> '' then
      sMsg := sMsg + Detections[i].ImagePath;
      
    if Detections[i].AttackChain <> '' then
      sMsg := sMsg + LineEnding + '  Attack Chain: ' + Detections[i].AttackChain;
  end;

  sTitle := Trim(sTitle);
  sMsg := Trim(sMsg);
  if (sTitle = '') and (sMsg = '') then
    Exit;

  TAlertForm.ShowAlert(sTitle, sMsg, Sev, 0);
end;

// Runs on the main thread (via Synchronize) whenever the behavior engine
// writes a message to the HydraHipEvent pipe (threat alert, HIPS prompt,
// verdict, ...).
procedure TForm1.OnHipMessage(Sender: TObject; const AKind, AText: string);
var
  CleanKind, CleanText: string;
  Parts: TStringList;
  ReqId, Pid, AppName, ExePath, Target, Verdict, SigStatus, Reason, DllChain: string;
  TitleStr, MsgStr, sFlag: string;
  IsRebootReq: Boolean;
  sKey: string;
  idx: Integer;
  Hist: string;
begin
  CleanKind := Trim(AKind);
  CleanText := Trim(AText);
  if (CleanKind = '') and (CleanText = '') then
    Exit;

  if CleanKind = 'CONSOLE_ENROLLED' then
  begin
    TAlertForm.ShowAlert('Web Management Console Connected',
      'This device has been paired with the VirusKov Web Console using a Public Key (' + CleanText + ').',
      asSuccess, 6000);
    Exit;
  end;

  if CleanKind = 'HIPS_ASK' then
  begin
    Parts := TStringList.Create;
    try
      Parts.Delimiter := '|';
      Parts.StrictDelimiter := True;
      Parts.DelimitedText := CleanText;

      ReqId := ''; Pid := '0'; AppName := 'Unknown Application'; ExePath := '';
      Target := ''; Verdict := 'unknown'; SigStatus := 'unsigned'; Reason := 'Default Deny';
      DllChain := '';

      if Parts.Count > 0 then ReqId := Parts[0];
      if Parts.Count > 1 then Pid := Parts[1];
      if Parts.Count > 2 then AppName := Parts[2];
      if Parts.Count > 3 then ExePath := Parts[3];
      if Parts.Count > 4 then Target := Parts[4];
      if Parts.Count > 5 then Verdict := Parts[5];
      if Parts.Count > 6 then SigStatus := Parts[6];
      if Parts.Count > 7 then Reason := Parts[7];
      if Parts.Count > 8 then DllChain := Parts[8];

      // Record current request into behavior history
      if (FBehaviorLogs <> nil) and (ExePath <> '') then
      begin
        sKey := LowerCase(ExePath);
        idx := FBehaviorLogs.IndexOfName(sKey);
        if idx = -1 then
          FBehaviorLogs.Add(sKey + '=' + FormatDateTime('hh:nn:ss', Now) + ' - Outbound Connection to ' + Target)
        else
          FBehaviorLogs[idx] := sKey + '=' + FBehaviorLogs.ValueFromIndex[idx] + LineEnding +
            FormatDateTime('hh:nn:ss', Now) + ' - Outbound Connection to ' + Target;
      end;

      if (Pos('\', Target) = 1) or (Pos('port', LowerCase(ReqId)) = 1) or (Pos('\\.\', Target) = 1) or (Pos('driver', LowerCase(Reason)) > 0) then
      begin
        TitleStr := 'HIPS Driver Port Alert: ' + AppName;
        MsgStr := '=== 1. PROCESS & KERNEL DRIVER PORT ===' + LineEnding +
                  'Application: ' + AppName + ' (PID: ' + Pid + ')' + LineEnding +
                  'Binary Path: ' + ExePath + LineEnding +
                  'Kernel Target Port: ' + Target + LineEnding +
                  'Interception Trigger: ' + Reason + LineEnding + LineEnding +
                  '=== 2. TRUST ASSESSMENT ===' + LineEnding +
                  'Digital Signature: ' + SigStatus + LineEnding +
                  'Cloud & Static ML Verdict: ' + Verdict + LineEnding + LineEnding +
                  '=== 3. SECURITY WARNING ===' + LineEnding +
                  'An application is attempting to connect to a kernel driver communication port.' + LineEnding +
                  'This technique is commonly associated with BYOVD (Bring Your Own Vulnerable Driver) and LPE attacks.' + LineEnding;
      end
      else
      begin
        TitleStr := 'Firewall / HIPS: ' + AppName;
        MsgStr := '=== 1. PROCESS SUMMARY ===' + LineEnding +
                  'Application: ' + AppName + ' (PID: ' + Pid + ')' + LineEnding +
                  'Binary Path: ' + ExePath + LineEnding +
                  'Network Target: ' + Target + LineEnding +
                  'Interception Trigger: ' + Reason + LineEnding + LineEnding +
                  '=== 2. STATIC PE ML & SIGNATURE STATUS ===' + LineEnding +
                  'Digital Signature: ' + SigStatus + LineEnding +
                  'Cloud & Static ML Verdict: ' + Verdict + LineEnding;

        // Extract static trust level & publisher
        if (Pos('trusted', LowerCase(SigStatus)) > 0) or (Pos('valid', LowerCase(SigStatus)) > 0) then
          MsgStr := MsgStr + 'Static Assessment: Valid Trusted Certificate' + LineEnding + LineEnding
        else if Pos('unsigned', LowerCase(SigStatus)) > 0 then
          MsgStr := MsgStr + 'Static Assessment: UNTRUSTED / UNSIGNED BINARY (Zero Trust Alert)' + LineEnding + LineEnding
        else
          MsgStr := MsgStr + 'Static Assessment: ' + SigStatus + LineEnding + LineEnding;
      end;

      MsgStr := MsgStr + '=== 3. RECORDED BEHAVIOR & API TIMELINE ===';

      if (FBehaviorLogs <> nil) and (ExePath <> '') then
      begin
        sKey := LowerCase(ExePath);
        idx := FBehaviorLogs.IndexOfName(sKey);
        if idx <> -1 then
        begin
          Hist := FBehaviorLogs.ValueFromIndex[idx];
          if Hist <> '' then
            MsgStr := MsgStr + LineEnding + Hist
          else
            MsgStr := MsgStr + LineEnding + '(No prior API or process behaviors recorded)';
        end
        else
          MsgStr := MsgStr + LineEnding + '(No prior API or process behaviors recorded)';
      end
      else
        MsgStr := MsgStr + LineEnding + '(No prior API or process behaviors recorded)';

      if DllChain <> '' then
      begin
        MsgStr := MsgStr + LineEnding + LineEnding +
                  '=== 4. DLL ATTACK CHAIN & MODULE MAPPING ===' + LineEnding +
                  DllChain;
      end;

      TAlertForm.ShowInteractivePrompt(TitleStr, MsgStr, ReqId, ExePath);
    finally
      Parts.Free;
    end;
    Exit;
  end;

  // Process ML Verdict events from engine
  if CleanKind = 'HIPS_VERDICT' then
  begin
    Parts := TStringList.Create;
    try
      Parts.Delimiter := '|';
      Parts.StrictDelimiter := True;
      Parts.DelimitedText := CleanText;
      if Parts.Count >= 3 then
      begin
        ExePath := Parts[1];
        Verdict := Parts[2];
        Reason := 'Dynamic ML Analysis';
        if Parts.Count >= 4 then Reason := Parts[3];
        if (FMLPredictions <> nil) and (ExePath <> '') then
        begin
          sKey := LowerCase(ExePath);
          idx := FMLPredictions.IndexOfName(sKey);
          if idx = -1 then
            FMLPredictions.Add(sKey + '=ML Verdict: ' + Verdict + ' | ' + Reason)
          else
            FMLPredictions[idx] := sKey + '=ML Verdict: ' + Verdict + ' | ' + Reason;
        end;
      end;
    finally
      Parts.Free;
    end;
    Exit;
  end;

  // Process Threat Alerts from engine
  if CleanKind = 'THREAT_ALERT' then
  begin
    Parts := TStringList.Create;
    try
      Parts.Delimiter := '|';
      Parts.StrictDelimiter := True;
      Parts.DelimitedText := CleanText;
      if Parts.Count >= 2 then
      begin
        TitleStr := Parts[0];
        ExePath := Parts[1];
        if TitleStr = '' then
          TitleStr := 'Malware.LocalDetection';

        // Throttle repeated popups for same executable path within 10 seconds
        sKey := LowerCase(ExePath);
        if (FRecentAlerts <> nil) and (sKey <> '') then
        begin
          idx := FRecentAlerts.IndexOfName(sKey);
          if idx <> -1 then
          begin
            // Check last alert timestamp
            if (Now - StrToDateTimeDef(FRecentAlerts.ValueFromIndex[idx], 0)) * 86400 < 10.0 then
              Exit; // Suppress duplicate alert within 10 seconds
            FRecentAlerts.ValueFromIndex[idx] := DateTimeToStr(Now);
          end
          else
          begin
            if FRecentAlerts.Count > 200 then
              FRecentAlerts.Delete(0);
            FRecentAlerts.Add(sKey + '=' + DateTimeToStr(Now));
          end;
        end;

        if (FMLPredictions <> nil) and (ExePath <> '') then
        begin
          idx := FMLPredictions.IndexOfName(sKey);
          if idx = -1 then
            FMLPredictions.Add(sKey + '=High Risk Detection: ' + TitleStr)
          else
            FMLPredictions[idx] := sKey + '=High Risk Detection: ' + TitleStr;
        end;

        // Explicit reboot flag from engine (Parts[2] = '1' or 'reboot_required').
        // This guarantees that virus names like "Trojan.RestartToClean" or similar
        // will NEVER falsely trigger a restart prompt.
        IsRebootReq := False;
        if Parts.Count >= 3 then
        begin
          sFlag := LowerCase(Trim(Parts[2]));
          if (sFlag = '1') or (sFlag = 'true') or (sFlag = 'reboot_required') then
            IsRebootReq := True;
        end;

        // Backward compatibility: explicit engine system message starting with 'Malicious file locked!'
        if (not IsRebootReq) and (Pos('malicious file locked', LowerCase(TitleStr)) = 1) then
          IsRebootReq := True;

        if IsRebootReq then
        begin
          TAlertForm.ShowRestartPrompt('Threat Cleanup Requires Restart',
            'The infected file could not be deleted immediately because it is locked by the system or a running process.' + LineEnding +
            'Threat: ' + TitleStr + LineEnding +
            'File: ' + ExePath + LineEnding + LineEnding +
            'Removal is scheduled for the next system restart.');
        end
        else
        begin
          if (Parts.Count >= 4) and (Trim(Parts[3]) <> '') then
            TAlertForm.ShowAlert('Threat Alert: ' + TitleStr,
              ExePath + LineEnding + LineEnding + 'Attack Chain: ' + Parts[3], asCritical, 8500)
          else
            TAlertForm.ShowAlert('Threat Alert: ' + TitleStr, ExePath, asCritical, 7000);
        end;
      end;
    finally
      Parts.Free;
    end;
    Exit;
  end;

  // Process dynamic telemetry events forwarded directly from C++
  if CleanKind = 'BEHAVIOR_EVENT' then
  begin
    Parts := TStringList.Create;
    try
      Parts.Delimiter := '|';
      Parts.StrictDelimiter := True;
      Parts.DelimitedText := CleanText;
      if Parts.Count >= 2 then
      begin
        ExePath := Parts[0];
        Reason := Parts[1];
        if (FBehaviorLogs <> nil) and (ExePath <> '') then
        begin
          sKey := LowerCase(ExePath);
          idx := FBehaviorLogs.IndexOfName(sKey);
          if idx = -1 then
            FBehaviorLogs.Add(sKey + '=' + FormatDateTime('hh:nn:ss', Now) + ' - ' + Reason)
          else
            FBehaviorLogs[idx] := sKey + '=' + FBehaviorLogs.ValueFromIndex[idx] + LineEnding +
              FormatDateTime('hh:nn:ss', Now) + ' - ' + Reason;
        end;
      end;
    finally
      Parts.Free;
    end;
    Exit;
  end;

  // Process Zero Trust auto-trigger notice from C++ engine
  if CleanKind = 'ZERO_TRUST_TRIGGERED' then
  begin
    FZeroTrustEnabled := True;
    SetZeroTrustCaption(True);
    TAlertForm.ShowAlert('Zero Trust / Lockdown Active',
      CleanText + LineEnding + '20 or more threats detected. All unknown executable launches will be suspended.',
      asCritical, 8000);
    Exit;
  end;

  // Process system cleaned notification when threats are remediated
  if CleanKind = 'SYSTEM_CLEANED_NOTICE' then
  begin
    TAlertForm.ShowAlert('System Remediated',
      CleanText + LineEnding + 'Threats have been remediated. You can disable Zero Trust mode from the tray icon if desired.',
      asSuccess, 8000);
    Exit;
  end;

  TAlertForm.ShowAlert(CleanKind, CleanText, asInfo, 0);
end;

// ---------------------------------------------------------------------------
// Pause / Resume Protection
//
// The toggle lives in HKLM\SOFTWARE\Owlyshield!PROTECTION_PAUSED ("1"/"0").
// The agent re-reads it at most once per second; while set, only detection
// *actions* (quarantine/kill) are suppressed — monitoring and event flow
// keep running.
// ---------------------------------------------------------------------------

function TForm1.ReadProtectionPaused: Boolean;
begin
  Result := FProtectionPaused;
end;

procedure TForm1.WriteProtectionPaused(APaused: Boolean);
var
  Req, Resp: string;
begin
  if APaused then
    Req := '{"jsonrpc":"2.0","id":1,"method":"setProtectionPaused","params":{"paused":true}}'
  else
    Req := '{"jsonrpc":"2.0","id":1,"method":"setProtectionPaused","params":{"paused":false}}';

  // Send directly to edrsvc in-memory via JSON-RPC
  HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp);

  FProtectionPaused := APaused;
  SetPauseCaption(APaused);

  if APaused then
  begin
    LoadStateIcon('off');
    TrayIcon1.Hint := 'HydraDragon EDR Agent' + LineEnding +
      'Status: Protection PAUSED';
    TAlertForm.ShowAlert('Protection paused',
      'Detection and quarantine actions are suspended in edrsvc.',
      asWarning, 4000);
  end
  else
  begin
    LoadStateIcon('on');
    TrayIcon1.Hint := 'HydraDragon EDR Agent' + LineEnding +
      'Status: Protected';
    TAlertForm.ShowAlert('Protection resumed',
      'Detection and quarantine actions are active again.',
      asSuccess, 3000);
  end;
end;

procedure TForm1.SetPauseCaption(APaused: Boolean);
begin
  if MenuPauseResume <> nil then
  begin
    if APaused then
      MenuPauseResume.Caption := 'Resume Protection'
    else
      MenuPauseResume.Caption := 'Pause Protection';
  end;
end;

procedure TForm1.MenuPauseResumeClick(Sender: TObject);
begin
  WriteProtectionPaused(not ReadProtectionPaused);
end;

// ---------------------------------------------------------------------------
// MITM Interception toggle (firewall TLS proxy)
//
// Reads/writes the live engine flag through edrsvc JSON-RPC
// (getMitmStatus/setMitmEnabled on 127.0.0.1:5890). The engine flips
// tls_proxy.auto_start, restarts/stops the listener immediately and
// persists the value to both settings files, so the toggle survives
// service restarts.
// ---------------------------------------------------------------------------

function TForm1.ReadMitmEnabled: Boolean;
var
  Req, Resp: string;
  j, d: TJSONData;
begin
  try
    Req := '{"jsonrpc":"2.0","id":1,"method":"getMitmStatus","params":{}}';
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.enabled');
        if d <> nil then
          FMitmEnabled := d.AsBoolean;
      finally
        j.Free;
      end;
    end;
  except
    // transport/parse failure: keep last known mirror value
  end;
  Result := FMitmEnabled;
end;

procedure TForm1.WriteMitmEnabled(AEnabled: Boolean);
var
  Req, Resp: string;
  j, d: TJSONData;
  Applied: Boolean;
begin
  if AEnabled then
    Req := '{"jsonrpc":"2.0","id":1,"method":"setMitmEnabled","params":{"enabled":true}}'
  else
    Req := '{"jsonrpc":"2.0","id":1,"method":"setMitmEnabled","params":{"enabled":false}}';

  // Send directly to edrsvc in-memory via JSON-RPC, and verify the engine
  // actually applied it. Never mirror a rejected state: an old DLL/service
  // answers success=false (or nothing), and the previous code toasted
  // success anyway, making the toggle look dead.
  Applied := False;
  try
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.success');
        Applied := (d <> nil) and d.AsBoolean;
      finally
        j.Free;
      end;
    end;
  except
    Applied := False;
  end;

  if not Applied then
  begin
    FMitmEnabled := ReadMitmEnabled;
    SetMitmCaption(FMitmEnabled);
    TAlertForm.ShowAlert('MITM toggle failed',
      'The engine did not apply the change (service or DLL may be outdated).',
      asCritical, 5000);
    Exit;
  end;

  FMitmEnabled := AEnabled;
  SetMitmCaption(AEnabled);

  if AEnabled then
    TAlertForm.ShowAlert('MITM All Traffic enabled',
      'Transparent TLS proxy is intercepting all outbound port 443 traffic.',
      asSuccess, 3000)
  else
    TAlertForm.ShowAlert('MITM All Traffic disabled',
      'HTTPS traffic flows direct; monitored hosts remain inspected.',
      asWarning, 4000);
end;

procedure TForm1.SetMitmCaption(AEnabled: Boolean);
begin
  if MenuMitmToggle <> nil then
  begin
    if AEnabled then
    begin
      MenuMitmToggle.Caption := 'MITM All Traffic: ENABLED (Disable)';
      MenuMitmToggle.Checked := True;
    end
    else
    begin
      MenuMitmToggle.Caption := 'MITM All Traffic: Disabled (Enable)';
      MenuMitmToggle.Checked := False;
    end;
  end;
end;

procedure TForm1.MenuMitmToggleClick(Sender: TObject);
begin
  WriteMitmEnabled(not ReadMitmEnabled);
end;

// ---------------------------------------------------------------------------
// Add MITM bypass host
//
// Asks for a host and adds it to tls_proxy.bypass_hosts of the live engine
// through edrsvc JSON-RPC (addMitmBypassHost). The engine normalizes the
// entry (a pasted URL becomes its host), applies it to the next connection
// and persists it. Result codes: 1 - added, 2 - already in the list,
// 0 - engine is not running, -1 - not a host name.
// ---------------------------------------------------------------------------

procedure TForm1.MenuAddBypassHostClick(Sender: TObject);
var
  Host, Req, Resp: string;
  ReqObj: TJSONObject;
  Params: TJSONObject;
  j, d: TJSONData;
  Code: Integer;
  Answered: Boolean;
begin
  Host := '';
  if not InputQuery('Add MITM bypass host',
    'Host that must not be intercepted (example.com, *.example.com, host:port or a URL):',
    Host) then
    Exit;
  Host := Trim(Host);
  if Host = '' then
    Exit;

  // Build the request with fpjson so the host is escaped correctly.
  Params := TJSONObject.Create;
  Params.Add('host', Host);
  ReqObj := TJSONObject.Create;
  try
    ReqObj.Add('jsonrpc', '2.0');
    ReqObj.Add('id', 1);
    ReqObj.Add('method', 'addMitmBypassHost');
    ReqObj.Add('params', Params);
    Req := ReqObj.AsJSON;
  finally
    ReqObj.Free;
  end;

  Code := 0;
  Answered := False;
  try
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.code');
        if d <> nil then
        begin
          Code := d.AsInteger;
          Answered := True;
        end;
      finally
        j.Free;
      end;
    end;
  except
    Answered := False;
  end;

  if not Answered then
    TAlertForm.ShowAlert('Add bypass host failed',
      'The service did not answer (service or DLL may be outdated).',
      asCritical, 5000)
  else if Code = 1 then
    TAlertForm.ShowAlert('MITM bypass host added',
      Host + ' is no longer intercepted by the TLS proxy.',
      asSuccess, 4000)
  else if Code = 2 then
    TAlertForm.ShowAlert('MITM bypass host',
      Host + ' is already in the bypass list.',
      asWarning, 4000)
  else if Code = -1 then
    TAlertForm.ShowAlert('Add bypass host failed',
      'Not a host name: ' + Host,
      asCritical, 5000)
  else
    TAlertForm.ShowAlert('Add bypass host failed',
      'The firewall engine is not running.',
      asCritical, 5000);
end;

// ---------------------------------------------------------------------------
// Cloud Wait Mode toggle (Firewall unknown verdict hold & observation mode)
//
// Reads/writes the Cloud Wait Mode flag through edrsvc JSON-RPC
// (getCloudWaitStatus/setCloudWaitEnabled on 127.0.0.1:5890). When active,
// if cloud verification is unknown (both Viruskov and Comodo), traffic is held
// briefly and allowed through without cutting the connection.
// ---------------------------------------------------------------------------

function TForm1.ReadCloudWaitEnabled: Boolean;
var
  Req, Resp: string;
  j, d: TJSONData;
begin
  try
    Req := '{"jsonrpc":"2.0","id":1,"method":"getCloudWaitStatus","params":{}}';
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.enabled');
        if d <> nil then
          FCloudWaitEnabled := d.AsBoolean;
      finally
        j.Free;
      end;
    end;
  except
    // transport/parse failure: keep last known mirror value
  end;
  Result := FCloudWaitEnabled;
end;

procedure TForm1.WriteCloudWaitEnabled(AEnabled: Boolean);
var
  Req, Resp: string;
  j, d: TJSONData;
  Applied: Boolean;
begin
  if AEnabled then
    Req := '{"jsonrpc":"2.0","id":1,"method":"setCloudWaitEnabled","params":{"enabled":true}}'
  else
    Req := '{"jsonrpc":"2.0","id":1,"method":"setCloudWaitEnabled","params":{"enabled":false}}';

  Applied := False;
  try
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.success');
        Applied := (d <> nil) and d.AsBoolean;
      finally
        j.Free;
      end;
    end;
  except
    Applied := False;
  end;

  FCloudWaitEnabled := AEnabled;
  SetCloudWaitCaption(AEnabled);

  if AEnabled then
    TAlertForm.ShowAlert('Cloud Wait Mode: ENABLED',
      'Unknown cloud binaries are held briefly and kept alive without cutting internet.',
      asSuccess, 3000)
  else
    TAlertForm.ShowAlert('Cloud Wait Mode: Disabled (Strict Deny)',
      'Unknown cloud binaries are strictly blocked under Default Deny.',
      asWarning, 4000);
end;

procedure TForm1.SetCloudWaitCaption(AEnabled: Boolean);
begin
  if MenuCloudWaitToggle <> nil then
  begin
    if AEnabled then
    begin
      MenuCloudWaitToggle.Caption := 'Cloud Wait Mode: ENABLED (Disable)';
      MenuCloudWaitToggle.Checked := True;
    end
    else
    begin
      MenuCloudWaitToggle.Caption := 'Cloud Wait Mode: Disabled (Enable)';
      MenuCloudWaitToggle.Checked := False;
    end;
  end;
end;

procedure TForm1.MenuCloudWaitToggleClick(Sender: TObject);
begin
  WriteCloudWaitEnabled(not ReadCloudWaitEnabled);
end;

// ---------------------------------------------------------------------------
// Zero Trust / Lockdown Mode toggle
//
// Reads/writes the Zero Trust lockdown flag through edrsvc JSON-RPC
// (getZeroTrustStatus/setZeroTrustEnabled on 127.0.0.1:5890) and signals
// \\.\pipe\HydraHipDecision. When active, all unknown executable launches
// are suspended with ZwSuspendProcess until the user approves or blocks.
// ---------------------------------------------------------------------------

function TForm1.ReadZeroTrustEnabled: Boolean;
var
  Req, Resp: string;
  j, d: TJSONData;
begin
  try
    Req := '{"jsonrpc":"2.0","id":1,"method":"getZeroTrustStatus","params":{}}';
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.enabled');
        if d <> nil then
          FZeroTrustEnabled := d.AsBoolean;
      finally
        j.Free;
      end;
    end;
  except
    // transport/parse failure: keep last known value
  end;
  Result := FZeroTrustEnabled;
end;

procedure TForm1.WriteZeroTrustEnabled(AEnabled: Boolean);
var
  Req, Resp: string;
  j, d: TJSONData;
  Applied: Boolean;
begin
  if AEnabled then
    Req := '{"jsonrpc":"2.0","id":1,"method":"setZeroTrustEnabled","params":{"enabled":true}}'
  else
    Req := '{"jsonrpc":"2.0","id":1,"method":"setZeroTrustEnabled","params":{"enabled":false}}';

  Applied := False;
  try
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.success');
        Applied := (d <> nil) and d.AsBoolean;
      finally
        j.Free;
      end;
    end;
  except
    Applied := False;
  end;

  // Also notify via named pipe
  SendZeroTrustPipe(AEnabled);

  FZeroTrustEnabled := AEnabled;
  SetZeroTrustCaption(AEnabled);

  if AEnabled then
    TAlertForm.ShowAlert('Zero Trust Mode Enabled',
      'All unknown executables will be suspended and require user authorization.',
      asWarning, 4000)
  else
    TAlertForm.ShowAlert('Zero Trust Mode Disabled',
      'Standard protection mode is active.',
      asSuccess, 3000);
end;

procedure TForm1.SetZeroTrustCaption(AEnabled: Boolean);
begin
  if MenuZeroTrust <> nil then
  begin
    if AEnabled then
    begin
      MenuZeroTrust.Caption := 'Zero Trust Mode: ENABLED (Disable)';
      MenuZeroTrust.Checked := True;
    end
    else
    begin
      MenuZeroTrust.Caption := 'Zero Trust Mode: Disabled (Enable)';
      MenuZeroTrust.Checked := False;
    end;
  end;
end;

procedure TForm1.MenuZeroTrustClick(Sender: TObject);
begin
  WriteZeroTrustEnabled(not ReadZeroTrustEnabled);
end;

// ---------------------------------------------------------------------------
// Cloud Reputation toggle (Enable/Disable Cloud FLS & online scores)
//
// When disabled, openedr_static runs completely offline without consulting
// or trusting cloud scores.
// ---------------------------------------------------------------------------

function TForm1.ReadEnableCloudEnabled: Boolean;
var
  Req, Resp: string;
  j, d: TJSONData;
begin
  try
    Req := '{"jsonrpc":"2.0","id":1,"method":"getScannerConfig","params":{}}';
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.enableCloud');
        if d <> nil then
          FEnableCloudEnabled := d.AsBoolean;
      finally
        j.Free;
      end;
    end;
  except
  end;
  Result := FEnableCloudEnabled;
end;

procedure TForm1.WriteEnableCloudEnabled(AEnabled: Boolean);
var
  Req, Resp: string;
  j, d: TJSONData;
begin
  if AEnabled then
    Req := '{"jsonrpc":"2.0","id":1,"method":"setScannerConfig","params":{"enableCloud":true}}'
  else
    Req := '{"jsonrpc":"2.0","id":1,"method":"setScannerConfig","params":{"enableCloud":false}}';

  try
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.success');
      finally
        j.Free;
      end;
    end;
  except
  end;

  FEnableCloudEnabled := AEnabled;
  SetEnableCloudCaption(AEnabled);

  if AEnabled then
    TAlertForm.ShowAlert('Cloud Reputation: ENABLED',
      'OpenEDR will query Cloud FLS and verify online file reputations.',
      asInfo, 3000)
  else
    TAlertForm.ShowAlert('Cloud Reputation: DISABLED (Offline Mode)',
      'openedr_static will run offline without cloud scores or online lookups.',
      asInfo, 3000);
end;

procedure TForm1.SetEnableCloudCaption(AEnabled: Boolean);
begin
  if MenuEnableCloudToggle <> nil then
  begin
    if AEnabled then
    begin
      MenuEnableCloudToggle.Caption := 'Cloud Reputation: ENABLED (Disable)';
      MenuEnableCloudToggle.Checked := True;
    end
    else
    begin
      MenuEnableCloudToggle.Caption := 'Cloud Reputation: Disabled (Enable)';
      MenuEnableCloudToggle.Checked := False;
    end;
  end;
  if MenuCloudFirstToggle <> nil then
    MenuCloudFirstToggle.Enabled := AEnabled;
end;

procedure TForm1.MenuEnableCloudToggleClick(Sender: TObject);
begin
  WriteEnableCloudEnabled(not ReadEnableCloudEnabled);
end;

// ---------------------------------------------------------------------------
// Cloud-First Scanner Mode toggle
//
// Reads/writes the Cloud-First flag through edrsvc JSON-RPC
// (getScannerConfig/setScannerConfig on 127.0.0.1:5890). When active,
// standalone executables (every standalone exe) check Cloud FLS before local
// openedr_static scans.
// ---------------------------------------------------------------------------

function TForm1.ReadCloudFirstEnabled: Boolean;
var
  Req, Resp: string;
  j, d: TJSONData;
begin
  try
    Req := '{"jsonrpc":"2.0","id":1,"method":"getScannerConfig","params":{}}';
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.cloudFirst');
        if d <> nil then
          FCloudFirstEnabled := d.AsBoolean;
      finally
        j.Free;
      end;
    end;
  except
  end;
  Result := FCloudFirstEnabled;
end;

procedure TForm1.WriteCloudFirstEnabled(AEnabled: Boolean);
var
  Req, Resp: string;
  j, d: TJSONData;
  Applied: Boolean;
begin
  if AEnabled then
    Req := '{"jsonrpc":"2.0","id":1,"method":"setScannerConfig","params":{"cloudFirst":true,"preferCloudScan":true}}'
  else
    Req := '{"jsonrpc":"2.0","id":1,"method":"setScannerConfig","params":{"cloudFirst":false,"preferCloudScan":false}}';

  Applied := False;
  try
    if HttpPostJson(GUI_RPC_HOST, GUI_RPC_PORT, Req, Resp) then
    begin
      j := GetJSON(Resp);
      try
        d := j.FindPath('result.success');
        Applied := (d <> nil) and d.AsBoolean;
      finally
        j.Free;
      end;
    end;
  except
    Applied := False;
  end;

  FCloudFirstEnabled := AEnabled;
  SetCloudFirstCaption(AEnabled);

  if AEnabled then
    TAlertForm.ShowAlert('Scanner Mode: Cloud-First',
      'Standalone executables will query Cloud FLS before local static scanning.',
      asInfo, 3000)
  else
    TAlertForm.ShowAlert('Scanner Mode: Local-First',
      'Local static inspection engine takes priority over Cloud FLS.',
      asInfo, 3000);
end;

procedure TForm1.SetCloudFirstCaption(AEnabled: Boolean);
begin
  if MenuCloudFirstToggle <> nil then
  begin
    if AEnabled then
    begin
      MenuCloudFirstToggle.Caption := 'Cloud-First Scanner: ENABLED (Disable)';
      MenuCloudFirstToggle.Checked := True;
    end
    else
    begin
      MenuCloudFirstToggle.Caption := 'Cloud-First Scanner: Disabled (Enable)';
      MenuCloudFirstToggle.Checked := False;
    end;
  end;
end;

procedure TForm1.MenuCloudFirstToggleClick(Sender: TObject);
begin
  WriteCloudFirstEnabled(not ReadCloudFirstEnabled);
end;

procedure TForm1.MenuOpenHubClick(Sender: TObject);
begin
  if FHubForm = nil then
  begin
    FHubForm := THubForm.Create(Application);
    FHubForm.OnClose := @HubFormClosed;
    FHubForm.OnRequestExit := @MenuExitClick;
    FHubForm.OnOpenScanner := @MenuScannerClick;
    FHubForm.OnOpenQuarantine := @MenuQuarantineClick;
    FHubForm.OnOpenReputation := @MenuReputationClick;
    FHubForm.OnCheckUpdates := @MenuCheckUpdatesClick;
    FHubForm.OnTogglePause := @MenuPauseResumeClick;
    FHubForm.OnToggleMitm := @MenuMitmToggleClick;
    FHubForm.OnToggleCloudWait := @MenuCloudWaitToggleClick;
    FHubForm.OnOpenWebConsole := @MenuWebConsoleClick;
  end;
  FHubForm.Show;
  FHubForm.BringToFront;
  UpdateHubStatus(FLastState);
end;

procedure TForm1.HubFormClosed(Sender: TObject; var CloseAction: TCloseAction);
begin
  CloseAction := caFree;
  FHubForm := nil;
end;

procedure TForm1.MenuScannerClick(Sender: TObject);
begin
  if FScanForm = nil then
  begin
    FScanForm := TScanForm.Create(Application);
    FScanForm.OnClose := @ScanFormClosed;
  end;
  FScanForm.Show;
  FScanForm.BringToFront;
end;

procedure TForm1.ScanFormClosed(Sender: TObject; var CloseAction: TCloseAction);
begin
  CloseAction := caFree;
  FScanForm := nil;
end;

procedure TForm1.MenuQuarantineClick(Sender: TObject);
begin
  if FQuarForm = nil then
  begin
    FQuarForm := TQuarForm.Create(Application);
    FQuarForm.OnClose := @QuarFormClosed;
  end;
  FQuarForm.Show;
  FQuarForm.BringToFront;
end;

procedure TForm1.QuarFormClosed(Sender: TObject; var CloseAction: TCloseAction);
begin
  CloseAction := caFree;
  FQuarForm := nil;
end;

procedure TForm1.MenuReputationClick(Sender: TObject);
begin
  if FRepForm = nil then
  begin
    FRepForm := TRepForm.Create(Application);
    FRepForm.OnClose := @RepFormClosed;
  end;
  FRepForm.Show;
  FRepForm.BringToFront;
end;

procedure TForm1.RepFormClosed(Sender: TObject; var CloseAction: TCloseAction);
begin
  CloseAction := caFree;
  FRepForm := nil;
end;

procedure TForm1.MenuCheckUpdatesClick(Sender: TObject);
begin
  // An update a check already found and downloaded: install it. Otherwise check now.
  if FUpdatePending then
    OfferUpdateInstall
  else
    StartUpdateCheck(True);
end;

procedure TForm1.UpdateTimerTick(Sender: TObject);
begin
  // After the first check, every 6 hours.
  FUpdateTimer.Interval := 6 * 60 * 60 * 1000;
  StartUpdateCheck(False);
end;

procedure TForm1.StartUpdateCheck(AManual: Boolean);
begin
  if FUpdateChecking then
  begin
    if AManual then
      TAlertForm.ShowAlert('Updates', 'An update check is already running.', asInfo, 3000);
    Exit;
  end;
  FUpdateChecking := True;
  FUpdateManual := AManual;
  if AManual then
    TAlertForm.ShowAlert('Updates', 'Checking the latest release...', asInfo, 3000);
  TUpdateCheckThread.Create(@OnUpdateDone);
end;

procedure TForm1.OnUpdateDone(Sender: TObject; AResult: TUpdateResult;
  const AInfo: TUpdateInfo);
begin
  FUpdateChecking := False;
  case AResult of
    urAvailable:
      begin
        FUpdatePending := True;
        FPendingUpdate := AInfo;
        MenuCheckUpdates.Caption := 'Install update (' + AInfo.Tag + ')';
        RefreshStatus(False);
        if FUpdateManual then
          OfferUpdateInstall
        else if not SameText(FNotifiedUpdateTag, AInfo.Tag) then
        begin
          FNotifiedUpdateTag := AInfo.Tag;
          TAlertForm.ShowUpdatePrompt('Update available',
            'A new version (' + AInfo.Tag + ') is downloaded and ready to install.' +
            LineEnding +
            'The agent updates in place; Windows will ask for administrator rights.',
            AInfo.MsiPath);
        end;
      end;
    urUpToDate:
      begin
        FUpdatePending := False;
        FNotifiedUpdateTag := '';
        MenuCheckUpdates.Caption := 'Check for updates';
        RefreshStatus(False);
        if FUpdateManual then
          TAlertForm.ShowAlert('Updates', 'You have the latest release (' + AInfo.Tag + ').',
            asSuccess, 4000);
      end;
    urFailed:
      // A background check that fails (offline, rate limited) stays quiet and
      // retries at the next interval.
      if FUpdateManual then
        TAlertForm.ShowAlert('Updates', 'Update check failed: ' + AInfo.Error,
          asWarning, 8000);
  end;
end;

procedure TForm1.OfferUpdateInstall;
begin
  if not FileExists(FPendingUpdate.MsiPath) then
  begin
    // The cached MSI is gone: find it again.
    FUpdatePending := False;
    MenuCheckUpdates.Caption := 'Check for updates';
    StartUpdateCheck(True);
    Exit;
  end;
  if MessageDlg('Install update',
    FPendingUpdate.Tag + ' is ready to install.' + LineEnding + LineEnding +
    'The agent is updated in place; Windows asks for administrator rights and may ' +
    'ask to restart.' + LineEnding + LineEnding + 'Install now?',
    mtConfirmation, [mbYes, mbNo], 0) <> mrYes then
    Exit;
  if not InstallUpdate(FPendingUpdate.MsiPath) then
    TAlertForm.ShowAlert('Install update',
      'The installer could not be started (cancelled or blocked): ' + FPendingUpdate.MsiPath,
      asWarning, 8000);
end;

procedure TForm1.RunCommand(ACmd: TSvcCommand);
begin
  if FBusy then
  begin
    TAlertForm.ShowAlert('Busy', 'Another operation is still running, please wait.',
      asWarning, 3000);
    Exit;
  end;

  FBusy := True;
  UpdateMenuEnabled(FLastState);
  LoadStateIcon('busy');
  TrayIcon1.Hint := 'HydraDragon EDR Agent' + LineEnding + 'Operation in progress...';

  TSvcCommandThread.Create(FAgentExePath, CommandToArg(ACmd), ACmd,
    @OnCommandDone);
end;

procedure TForm1.OnCommandDone(Sender: TObject; Cmd: TSvcCommand;
  Success: Boolean; ExitCode: DWORD; const Output: string);
var
  sTitle, sMsg: string;
begin
  FBusy := False;

  case Cmd of
    scStart:     sTitle := 'Start service';
    scStop:      sTitle := 'Stop service';
    scInstall:   sTitle := 'Install service';
    scUninstall: sTitle := 'Uninstall service';
  else
    sTitle := 'Service operation';
  end;

  if Success then
  begin
    sMsg := sTitle + ' completed successfully.';
    TAlertForm.ShowAlert(sTitle, sMsg, asSuccess, 4000);
  end
  else
  begin
    sMsg := sTitle + ' failed (exit code: ' + IntToStr(ExitCode) + ').';
    if Output <> '' then
      sMsg := sMsg + LineEnding + Output;
    TAlertForm.ShowAlert(sTitle + ' failed', sMsg, asCritical, 0);
  end;

  // Restart = stop first, then start if it succeeded
  if FRestartPending and (Cmd = scStop) then
  begin
    FRestartPending := False;
    if Success then
      RunCommand(scStart);
  end;

  RefreshStatus(False);
end;

procedure TForm1.MenuAllowUnloadClick(Sender: TObject);
begin
  MessageDlg('Self-Protection (Allow Unload)',
    'Kernel self-protection is enforced by the HydraDragon EDR driver ' +
    '(edrdrv) and cannot be switched off from this menu while the service ' +
    'is running.' + LineEnding + LineEnding +
    'To unload the agent: use Uninstall Service (administrator/UAC) and ' +
    'restart Windows when the driver is still loaded. Protection can be ' +
    'paused temporarily with "Pause Protection" without unloading the driver.',
    mtInformation, [mbOK], 0);
end;

procedure TForm1.MenuStartClick(Sender: TObject);
begin
  RunCommand(scStart);
end;

procedure TForm1.MenuStopClick(Sender: TObject);
begin
  RunCommand(scStop);
end;

procedure TForm1.MenuRestartClick(Sender: TObject);
begin
  FRestartPending := True;
  RunCommand(scStop);
end;

procedure TForm1.MenuInstallClick(Sender: TObject);
begin
  if MessageDlg('Install service',
       'The HydraDragon EDR agent will be installed as a Windows service. ' +
       'Continue?', mtConfirmation, [mbYes, mbNo], 0) = mrYes then
    RunCommand(scInstall);
end;

procedure TForm1.MenuUninstallClick(Sender: TObject);
begin
  if MessageDlg('Uninstall service',
       'The HydraDragon EDR agent will be removed from the system and ' +
       'protection will stop. Continue?', mtWarning, [mbYes, mbNo], 0) = mrYes then
    RunCommand(scUninstall);
end;

procedure TForm1.MenuWebConsoleClick(Sender: TObject);
begin
  OpenURL('https://viruskov.com/console/');
end;

procedure TForm1.MenuPairConsoleClick(Sender: TObject);
var
  PubKey, CurrentPub: string;
  DataDir, PubKeyFile, TokenFile, Content: string;
  SL: TStringList;
  FS: TFileStream;
  WroteOk: Boolean;
begin
  DataDir := Trim(SysUtils.GetEnvironmentVariable('ProgramData'));
  if DataDir = '' then
    DataDir := 'C:\ProgramData';
  DataDir := IncludeTrailingPathDelimiter(DataDir) + 'edrsvc';
  PubKeyFile := DataDir + PathDelim + 'console_public_key.txt';
  TokenFile := DataDir + PathDelim + 'console_agent_token.txt';

  CurrentPub := '';
  if FileExists(PubKeyFile) then
  begin
    SL := TStringList.Create;
    try
      try
        SL.LoadFromFile(PubKeyFile);
        CurrentPub := Trim(SL.Text);
      except
      end;
    finally
      SL.Free;
    end;
  end;

  PubKey := CurrentPub;
  if not InputQuery(
    'Pair with VirusKov Web Console (Public Key)',
    'Paste the PUBLIC Key (VKPUB-...) obtained from viruskov.com/console/.' +
    LineEnding +
    'SECURITY: Enter ONLY the PUBLIC key (VKPUB-...); NEVER enter your Private Key here!' +
    LineEnding + '(Leave empty and click OK to disconnect):',
    PubKey) then
    Exit;

  PubKey := Trim(PubKey);
  if (PubKey <> '') and ((Pos('VKPUB-', PubKey) <> 1) or (Length(PubKey) < 80)) then
  begin
    TAlertForm.ShowAlert('Invalid Public Key',
      'The key must start with VKPUB- and be a valid ECDSA P-256 Public Key. ' +
      'Never enter a Private Key (VKPRIV-...)!',
      asCritical, 7000);
    Exit;
  end;

  WroteOk := False;
  if PubKey = '' then
  begin
    if FileExists(PubKeyFile) then
    begin
      if SysUtils.DeleteFile(PubKeyFile) or (not FileExists(PubKeyFile)) then
        WroteOk := True
      else
      begin
        try
          FS := TFileStream.Create(PubKeyFile, fmCreate);
          FS.Free;
          WroteOk := True;
        except
        end;
      end;
    end
    else
      WroteOk := True;

    if FileExists(TokenFile) then
      SysUtils.DeleteFile(TokenFile);
  end
  else
  begin
    try
      ForceDirectories(DataDir);
      FS := TFileStream.Create(PubKeyFile, fmCreate);
      try
        Content := PubKey + LineEnding;
        if Length(Content) > 0 then
          FS.WriteBuffer(Content[1], Length(Content));
      finally
        FS.Free;
      end;
      WroteOk := True;
    except
    end;
  end;

  if not WroteOk then
  begin
    TAlertForm.ShowAlert('Could Not Save Public Key',
      'Failed to write to ' + PubKeyFile + '. Please check folder permissions for ProgramData\edrsvc.',
      asCritical, 7000);
    Exit;
  end;

  if PubKey = '' then
    TAlertForm.ShowAlert('Web Console Disconnected',
      'The Public Key on this device has been removed.',
      asInfo, 4000)
  else
    TAlertForm.ShowAlert('Public Key Saved',
      'edrsvc will connect to your viruskov.com/console/ panel within a few seconds.',
      asInfo, 5000);
end;

procedure TForm1.MenuExitClick(Sender: TObject);
begin
  TrayIcon1.Visible := False;
  Application.Terminate;
end;

end.
