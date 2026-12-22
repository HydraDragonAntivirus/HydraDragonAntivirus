unit UTheme;

{ ---------------------------------------------------------------------------
  UTheme - Shared HydraDragon / VirusKov dark obsidian theme and logo renderer.

  Matches THubForm's obsidian palette 1:1:
  - Win11 DWM dark title bar + rounded window corners
  - Authentic VIRUSKOV vector wordmark (titanium white "VIRUS" + crimson
    #FF2438 "KOV" with the signature sliced K and razor highlight)
  - Custom-drawn rounded button overlays mirroring every TButton automatically
    (preserving Enabled, Visible, Caption, Bounds, and OnClick seamlessly)
  - Dark card borders on TPanel surfaces
  - Windows DarkMode_Explorer theming + dark background/text on TListView
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Windows, Classes, SysUtils, Forms, Controls, Graphics, StdCtrls, ExtCtrls,
  ComCtrls, LCLIntf, LCLType, Messages;

function VkBg: TColor; inline;
function VkHeader: TColor; inline;
function VkSurface: TColor; inline;
function VkSurfaceHover: TColor; inline;
function VkBorder: TColor; inline;
function VkCrimson: TColor; inline;
function VkCrimsonDark: TColor; inline;
function VkCyan: TColor; inline;
function VkEmerald: TColor; inline;
function VkAmber: TColor; inline;
function VkText: TColor; inline;
function VkTextSec: TColor; inline;
function VkTextMuted: TColor; inline;

procedure EnableDarkTitleBar(AForm: TCustomForm);
procedure DrawVirusKovLogo(ACanvas: TCanvas; const ARect: TRect; ABgColor: TColor);
function AttachVirusKovLogo(AHeader: TPanel; ATopOffset: Integer = 0): TPaintBox;
procedure ApplyDarkTheme(AForm: TCustomForm; AHeader: TPanel = nil; AAccent: TPanel = nil);

implementation

const
  DWMWA_USE_IMMERSIVE_DARK_MODE_20 = 20;
  DWMWA_USE_IMMERSIVE_DARK_MODE_19 = 19;
  DWMWA_WINDOW_CORNER_PREFERENCE   = 33;
  DWMWCP_ROUND                     = 2;

  LVM_FIRST            = $1000;
  LVM_SETBKCOLOR       = LVM_FIRST + 1;
  LVM_GETHEADER        = LVM_FIRST + 31;
  LVM_SETTEXTCOLOR     = LVM_FIRST + 36;
  LVM_SETTEXTBKCOLOR   = LVM_FIRST + 38;

type
  TDwmSetWindowAttribute = function(hwnd: HWND; dwAttribute: DWORD;
    pvAttribute: Pointer; cbAttribute: DWORD): HRESULT; stdcall;

  TSetWindowTheme = function(hwnd: HWND; pszSubAppName: PWideChar;
    pszSubIdList: PWideChar): HRESULT; stdcall;
  TSetPreferredAppMode = function(appMode: Integer): Integer; stdcall;
  TAllowDarkModeForWindow = function(hwnd: HWND; allow: BOOL): BOOL; stdcall;

  TLogoHelper = class
    class procedure PaintLogo(Sender: TObject);
    class procedure ClickLogo(Sender: TObject);
  end;

  TPanelBorderHelper = class
    class procedure PaintPanel(Sender: TObject);
  end;

  TVkBtnOverlay = class(TCustomControl)
  private
    FTarget: TButton;
    FAccent: TColor;
    FIsPrimary: Boolean;
    FHover: Boolean;
    FDown: Boolean;
    FLastCaption: string;
    FLastEnabled: Boolean;
    FLastVisible: Boolean;
    FLastBounds: TRect;
    procedure SyncFromTarget;
    procedure DetectStyle;
  protected
    procedure Paint; override;
    procedure MouseEnter; override;
    procedure MouseLeave; override;
    procedure MouseDown(Button: TMouseButton; Shift: TShiftState; X, Y: Integer); override;
    procedure MouseUp(Button: TMouseButton; Shift: TShiftState; X, Y: Integer); override;
    procedure Click; override;
  public
    constructor CreateForButton(AOwner: TComponent; ATarget: TButton);
  end;

  TVkFormSkin = class(TComponent)
  private
    FForm: TCustomForm;
    FTimer: TTimer;
    FButtons: TList;
    FListViews: TList;
    FThemedCtls: TList;
    FDarkApplied: Boolean;
    procedure OnTick(Sender: TObject);
  public
    constructor Create(AOwner: TComponent); override;
    destructor Destroy; override;
    procedure RegisterButton(ABtn: TButton);
    procedure RegisterListView(ALV: TListView);
    procedure RegisterThemedCtl(ACtl: TWinControl);
  end;

function VkBg: TColor; inline; begin Result := RGBToColor(7, 10, 16); end;
function VkHeader: TColor; inline; begin Result := RGBToColor(10, 14, 22); end;
function VkSurface: TColor; inline; begin Result := RGBToColor(14, 19, 30); end;
function VkSurfaceHover: TColor; inline; begin Result := RGBToColor(19, 26, 40); end;
function VkBorder: TColor; inline; begin Result := RGBToColor(28, 37, 54); end;
function VkCrimson: TColor; inline; begin Result := RGBToColor(255, 36, 56); end;
function VkCrimsonDark: TColor; inline; begin Result := RGBToColor(158, 11, 28); end;
function VkCyan: TColor; inline; begin Result := RGBToColor(14, 165, 233); end;
function VkEmerald: TColor; inline; begin Result := RGBToColor(16, 185, 129); end;
function VkAmber: TColor; inline; begin Result := RGBToColor(245, 158, 11); end;
function VkText: TColor; inline; begin Result := RGBToColor(244, 247, 252); end;
function VkTextSec: TColor; inline; begin Result := RGBToColor(148, 163, 184); end;
function VkTextMuted: TColor; inline; begin Result := RGBToColor(92, 108, 132); end;

function MixColor(C1, C2: TColor; T: Single): TColor;
var
  R1, G1, B1, R2, G2, B2: Byte;
begin
  if T < 0 then T := 0;
  if T > 1 then T := 1;
  RedGreenBlue(ColorToRGB(C1), R1, G1, B1);
  RedGreenBlue(ColorToRGB(C2), R2, G2, B2);
  Result := RGBToColor(
    Round(R1 + (R2 - R1) * T),
    Round(G1 + (G2 - G1) * T),
    Round(B1 + (B2 - B1) * T)
  );
end;

procedure ApplyWinTheme(AHwnd: HWND; const AName: PWideChar);
var
  Lib: HMODULE;
  Fn: TSetWindowTheme;
  FnMode: TSetPreferredAppMode;
  FnAllow: TAllowDarkModeForWindow;
begin
  if AHwnd = 0 then Exit;
  Lib := LoadLibrary('uxtheme.dll');
  if Lib <> 0 then
  try
    Pointer(FnMode) := GetProcAddress(Lib, MakeIntResourceA(135));
    if Assigned(FnMode) then
      FnMode(1); // AllowDark
    Pointer(FnAllow) := GetProcAddress(Lib, MakeIntResourceA(133));
    if Assigned(FnAllow) then
      FnAllow(AHwnd, True);
    Pointer(Fn) := GetProcAddress(Lib, 'SetWindowTheme');
    if Assigned(Fn) then
      Fn(AHwnd, AName, nil);
  finally
    FreeLibrary(Lib);
  end;
end;

procedure StyleListViewNative(ALV: TListView);
var
  Hdr: HWND;
  BgCol, TxtCol: COLORREF;
begin
  if (ALV = nil) or (not ALV.HandleAllocated) then Exit;
  BgCol := ColorToRGB(RGBToColor(11, 15, 24));
  TxtCol := ColorToRGB(VkText);
  SendMessage(ALV.Handle, LVM_SETBKCOLOR, 0, LPARAM(BgCol));
  SendMessage(ALV.Handle, LVM_SETTEXTBKCOLOR, 0, LPARAM(BgCol));
  SendMessage(ALV.Handle, LVM_SETTEXTCOLOR, 0, LPARAM(TxtCol));
  ApplyWinTheme(ALV.Handle, 'DarkMode_Explorer');
  Hdr := HWND(SendMessage(ALV.Handle, LVM_GETHEADER, 0, 0));
  if Hdr <> 0 then
    ApplyWinTheme(Hdr, 'DarkMode_ItemsView');
end;

procedure EnableDarkTitleBar(AForm: TCustomForm);
var
  Lib: HMODULE;
  Fn: TDwmSetWindowAttribute;
  DarkVal: BOOL;
  CornerPref: DWORD;
begin
  if (AForm = nil) or (not AForm.HandleAllocated) then Exit;
  Lib := LoadLibrary('dwmapi.dll');
  if Lib <> 0 then
  try
    Pointer(Fn) := GetProcAddress(Lib, 'DwmSetWindowAttribute');
    if Assigned(Fn) then
    begin
      DarkVal := True;
      if Failed(Fn(AForm.Handle, DWMWA_USE_IMMERSIVE_DARK_MODE_20, @DarkVal, SizeOf(DarkVal))) then
        Fn(AForm.Handle, DWMWA_USE_IMMERSIVE_DARK_MODE_19, @DarkVal, SizeOf(DarkVal));
      CornerPref := DWMWCP_ROUND;
      Fn(AForm.Handle, DWMWA_WINDOW_CORNER_PREFERENCE, @CornerPref, SizeOf(CornerPref));
    end;
  finally
    FreeLibrary(Lib);
  end;
end;

procedure DrawVirusKovLogo(ACanvas: TCanvas; const ARect: TRect; ABgColor: TColor);
var
  W, H, X0, Y0, VirusW, KovW, TotalW, Tx, Ty: Integer;
  SlashY1, SlashY2, Kx: Integer;
begin
  W := ARect.Right - ARect.Left;
  H := ARect.Bottom - ARect.Top;
  if (W <= 0) or (H <= 0) then Exit;

  ACanvas.Brush.Style := bsSolid;
  ACanvas.Brush.Color := ABgColor;
  ACanvas.FillRect(ARect);

  // Subtle pill badge around the wordmark (COMODO-style clean brand stamp)
  ACanvas.Brush.Color := RGBToColor(14, 16, 22);
  ACanvas.Pen.Color := RGBToColor(46, 24, 30);
  ACanvas.Pen.Width := 1;
  ACanvas.RoundRect(ARect.Left + 2, ARect.Top + 6, ARect.Right - 2, ARect.Bottom - 6, 8, 8);

  ACanvas.Brush.Style := bsClear;
  ACanvas.Font.Name := 'Segoe UI';
  ACanvas.Font.Height := -16;
  ACanvas.Font.Style := [fsBold];

  VirusW := ACanvas.TextWidth('VIRUS');
  KovW := ACanvas.TextWidth('KOV');
  TotalW := VirusW + KovW;
  X0 := ARect.Left + (W - TotalW) div 2;
  Y0 := ARect.Top + (H - ACanvas.TextHeight('VIRUSKOV')) div 2;

  ACanvas.Font.Color := RGBToColor(248, 250, 252);
  ACanvas.TextOut(X0, Y0, 'VIRUS');

  Kx := X0 + VirusW;
  ACanvas.Font.Color := VkCrimson;
  ACanvas.TextOut(Kx, Y0, 'KOV');

  Tx := Kx + 2;
  Ty := Y0 + ACanvas.TextHeight('KOV') - 3;
  SlashY1 := Y0 + 5;
  SlashY2 := Ty;
  ACanvas.Pen.Color := RGBToColor(255, 255, 255);
  ACanvas.Pen.Width := 1;
  ACanvas.MoveTo(Tx + 1, SlashY2 - 2);
  ACanvas.LineTo(Tx + 6, SlashY1 + 5);

  ACanvas.Brush.Style := bsSolid;
  ACanvas.Brush.Color := VkCrimson;
  ACanvas.Pen.Color := VkCrimson;
  ACanvas.RoundRect(Kx, ARect.Bottom - 10, Kx + KovW, ARect.Bottom - 8, 1, 1);

  if SlashY1 = SlashY2 then ;
end;

class procedure TLogoHelper.PaintLogo(Sender: TObject);
var
  PB: TPaintBox;
begin
  PB := TPaintBox(Sender);
  DrawVirusKovLogo(PB.Canvas, PB.ClientRect, PB.Color);
end;

class procedure TLogoHelper.ClickLogo(Sender: TObject);
begin
  OpenURL('https://viruskov.com');
end;

class procedure TPanelBorderHelper.PaintPanel(Sender: TObject);
var
  P: TPanel;
  R: TRect;
begin
  P := TPanel(Sender);
  R := P.ClientRect;
  P.Canvas.Brush.Style := bsClear;
  P.Canvas.Pen.Style := psSolid;
  P.Canvas.Pen.Width := 1;
  P.Canvas.Pen.Color := VkBorder;
  P.Canvas.Rectangle(R.Left, R.Top, R.Right, R.Bottom);
end;

function AttachVirusKovLogo(AHeader: TPanel; ATopOffset: Integer): TPaintBox;
var
  LogoW, LogoH: Integer;
begin
  Result := nil;
  if AHeader = nil then Exit;

  LogoW := 136;
  LogoH := 42;
  Result := TPaintBox.Create(AHeader);
  Result.Parent := AHeader;
  Result.Width := LogoW;
  Result.Height := LogoH;
  Result.Left := AHeader.ClientWidth - LogoW - 14;
  if ATopOffset > 0 then
    Result.Top := ATopOffset
  else
    Result.Top := (AHeader.ClientHeight - LogoH) div 2;
  Result.Anchors := [akTop, akRight];
  Result.Color := AHeader.Color;
  Result.Cursor := crHandPoint;
  Result.Hint := 'Open viruskov.com';
  Result.ShowHint := True;
  Result.OnPaint := @TLogoHelper.PaintLogo;
  Result.OnClick := @TLogoHelper.ClickLogo;
  Result.BringToFront;
end;

{ TVkBtnOverlay }

constructor TVkBtnOverlay.CreateForButton(AOwner: TComponent; ATarget: TButton);
begin
  inherited Create(AOwner);
  FTarget := ATarget;
  ControlStyle := ControlStyle + [csOpaque, csClickEvents] - [csAcceptsControls];
  Parent := ATarget.Parent;
  Cursor := crHandPoint;
  TabStop := False;
  DoubleBuffered := True;
  FTarget.TabStop := False;
  DetectStyle;
  FLastCaption := '';
  FLastEnabled := not ATarget.Enabled;
  FLastVisible := not ATarget.Visible;
  FLastBounds := Classes.Rect(-1, -1, -1, -1);
  SyncFromTarget;
  BringToFront;
end;

procedure TVkBtnOverlay.DetectStyle;
var
  Key: string;
begin
  Key := LowerCase(FTarget.Name + ' ' + FTarget.Caption);
  FIsPrimary := False;
  if (Pos('delete', Key) > 0) or (Pos('delbtn', Key) > 0) or
     (Pos('cancel', Key) > 0) or (Pos('stop', Key) > 0) or
     (Pos('quar', Key) > 0) then
  begin
    FAccent := VkCrimson;
    FIsPrimary := (Pos('delete', Key) > 0) or (Pos('cancel', Key) > 0);
  end
  else if (Pos('start', Key) > 0) or (Pos('apply', Key) > 0) or
          (Pos('restore', Key) > 0) or (Pos('addbtn', Key) > 0) or
          (Pos('add', Key) > 0) then
  begin
    FAccent := VkEmerald;
    FIsPrimary := (Pos('start', Key) > 0) or (Pos('apply', Key) > 0);
  end
  else
  begin
    FAccent := VkCyan;
    FIsPrimary := False;
  end;
end;

procedure TVkBtnOverlay.SyncFromTarget;
var
  R: TRect;
  Dirty: Boolean;
begin
  if FTarget = nil then Exit;
  Dirty := False;
  R := Classes.Rect(FTarget.Left, FTarget.Top,
    FTarget.Left + FTarget.Width, FTarget.Top + FTarget.Height);
  if (R.Left <> FLastBounds.Left) or (R.Top <> FLastBounds.Top) or
     (R.Right <> FLastBounds.Right) or (R.Bottom <> FLastBounds.Bottom) then
  begin
    SetBounds(R.Left, R.Top, FTarget.Width, FTarget.Height);
    Anchors := FTarget.Anchors;
    FLastBounds := R;
    Dirty := True;
  end;
  if FTarget.Caption <> FLastCaption then
  begin
    Caption := FTarget.Caption;
    FLastCaption := FTarget.Caption;
    Dirty := True;
  end;
  if FTarget.Enabled <> FLastEnabled then
  begin
    Enabled := FTarget.Enabled;
    FLastEnabled := FTarget.Enabled;
    if Enabled then Cursor := crHandPoint else Cursor := crDefault;
    Dirty := True;
  end;
  if FTarget.Visible <> FLastVisible then
  begin
    Visible := FTarget.Visible;
    FLastVisible := FTarget.Visible;
    if Visible then BringToFront;
    Dirty := True;
  end;
  if Dirty then
    Invalidate;
end;

procedure TVkBtnOverlay.MouseEnter;
begin
  inherited MouseEnter;
  FHover := True;
  Invalidate;
end;

procedure TVkBtnOverlay.MouseLeave;
begin
  inherited MouseLeave;
  FHover := False;
  FDown := False;
  Invalidate;
end;

procedure TVkBtnOverlay.MouseDown(Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
begin
  inherited MouseDown(Button, Shift, X, Y);
  if (Button = mbLeft) and Enabled then
  begin
    FDown := True;
    Invalidate;
  end;
end;

procedure TVkBtnOverlay.MouseUp(Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
begin
  inherited MouseUp(Button, Shift, X, Y);
  if FDown then
  begin
    FDown := False;
    Invalidate;
  end;
end;

procedure TVkBtnOverlay.Click;
begin
  if (FTarget <> nil) and FTarget.Enabled then
    FTarget.Click;
end;

procedure TVkBtnOverlay.Paint;
var
  R: TRect;
  FillCol, BdrCol, TxtCol, ParentCol: TColor;
  TW, TH: Integer;
begin
  R := ClientRect;
  ParentCol := VkSurface;
  if Parent is TPanel then
    ParentCol := TPanel(Parent).Color
  else if Parent is TCustomForm then
    ParentCol := TCustomForm(Parent).Color;

  Canvas.Brush.Style := bsSolid;
  Canvas.Brush.Color := ParentCol;
  Canvas.FillRect(R);

  if not Enabled then
  begin
    FillCol := RGBToColor(16, 21, 31);
    BdrCol := RGBToColor(28, 35, 48);
    TxtCol := VkTextMuted;
  end
  else if FIsPrimary then
  begin
    if FDown then
      FillCol := MixColor(FAccent, VkBg, 0.45)
    else if FHover then
      FillCol := MixColor(FAccent, VkBg, 0.15)
    else
      FillCol := MixColor(FAccent, VkBg, 0.28);
    BdrCol := FAccent;
    TxtCol := RGBToColor(255, 255, 255);
  end
  else
  begin
    if FDown then
      FillCol := MixColor(FAccent, VkBg, 0.72)
    else if FHover then
      FillCol := MixColor(FAccent, VkSurfaceHover, 0.80)
    else
      FillCol := RGBToColor(19, 25, 38);
    if FHover then
      BdrCol := FAccent
    else
      BdrCol := MixColor(FAccent, VkBorder, 0.65);
    TxtCol := VkText;
  end;

  Canvas.Brush.Color := FillCol;
  Canvas.Pen.Color := BdrCol;
  Canvas.Pen.Width := 1;
  Canvas.RoundRect(R.Left, R.Top, R.Right, R.Bottom, 7, 7);

  Canvas.Brush.Style := bsClear;
  Canvas.Font.Name := 'Segoe UI';
  Canvas.Font.Height := -12;
  if FIsPrimary then
    Canvas.Font.Style := [fsBold]
  else
    Canvas.Font.Style := [];
  Canvas.Font.Color := TxtCol;

  TW := Canvas.TextWidth(Caption);
  TH := Canvas.TextHeight(Caption);
  Canvas.TextOut((Width - TW) div 2, (Height - TH) div 2 + Ord(FDown), Caption);
end;

{ TVkFormSkin }

constructor TVkFormSkin.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  FForm := TCustomForm(AOwner);
  FButtons := TList.Create;
  FListViews := TList.Create;
  FThemedCtls := TList.Create;
  FTimer := TTimer.Create(Self);
  FTimer.Interval := 120;
  FTimer.OnTimer := @OnTick;
  FTimer.Enabled := True;
end;

destructor TVkFormSkin.Destroy;
begin
  FButtons.Free;
  FListViews.Free;
  FThemedCtls.Free;
  inherited Destroy;
end;

procedure TVkFormSkin.RegisterButton(ABtn: TButton);
begin
  FButtons.Add(TVkBtnOverlay.CreateForButton(Self, ABtn));
end;

procedure TVkFormSkin.RegisterListView(ALV: TListView);
begin
  FListViews.Add(ALV);
end;

procedure TVkFormSkin.RegisterThemedCtl(ACtl: TWinControl);
begin
  FThemedCtls.Add(ACtl);
end;

procedure TVkFormSkin.OnTick(Sender: TObject);
var
  i: Integer;
  C: TWinControl;
begin
  if (not FDarkApplied) and (FForm <> nil) and FForm.HandleAllocated then
  begin
    EnableDarkTitleBar(FForm);
    for i := 0 to FListViews.Count - 1 do
      StyleListViewNative(TListView(FListViews[i]));
    for i := 0 to FThemedCtls.Count - 1 do
    begin
      C := TWinControl(FThemedCtls[i]);
      if (C <> nil) and C.HandleAllocated then
        ApplyWinTheme(C.Handle, '');
    end;
    FDarkApplied := True;
  end;
  for i := 0 to FButtons.Count - 1 do
    TVkBtnOverlay(FButtons[i]).SyncFromTarget;
end;

procedure StyleControlsRecursive(AParent: TWinControl; AHeader, AAccent: TPanel;
  ASkin: TVkFormSkin);
var
  i: Integer;
  C: TControl;
  P: TPanel;
  L: TLabel;
  LV: TListView;
  E: TEdit;
begin
  for i := 0 to AParent.ControlCount - 1 do
  begin
    C := AParent.Controls[i];
    if C is TVkBtnOverlay then
      Continue;

    if C = AAccent then
    begin
      AAccent.Color := VkCrimson;
      AAccent.ParentColor := False;
      AAccent.ParentBackground := False;
      Continue;
    end;
    if C = AHeader then
    begin
      AHeader.Color := VkHeader;
      AHeader.ParentColor := False;
      AHeader.ParentBackground := False;
      AHeader.BevelOuter := bvNone;
      StyleControlsRecursive(AHeader, AHeader, AAccent, ASkin);
      Continue;
    end;

    if C is TButton then
    begin
      if ASkin <> nil then
        ASkin.RegisterButton(TButton(C));
      Continue;
    end
    else if C is TPanel then
    begin
      P := TPanel(C);
      if AParent = AHeader then
        P.Color := VkHeader
      else
        P.Color := VkSurface;
      P.ParentColor := False;
      P.ParentBackground := False;
      P.BevelOuter := bvNone;
      P.BorderStyle := bsNone;
      if (AParent <> AHeader) and not Assigned(P.OnPaint) then
        P.OnPaint := @TPanelBorderHelper.PaintPanel;
      StyleControlsRecursive(P, AHeader, AAccent, ASkin);
    end
    else if C is TLabel then
    begin
      L := TLabel(C);
      L.ParentColor := False;
      L.ParentFont := False;
      L.Font.Name := 'Segoe UI';
      if AParent = AHeader then
      begin
        if L.Font.Style * [fsBold] <> [] then
          L.Font.Color := VkText
        else if L.Font.Style * [fsUnderline] <> [] then
          L.Font.Color := VkCrimson
        else
          L.Font.Color := VkTextSec;
      end
      else
      begin
        if L.Font.Style * [fsBold] <> [] then
          L.Font.Color := VkText
        else
          L.Font.Color := VkTextSec;
      end;
    end
    else if C is TListView then
    begin
      LV := TListView(C);
      LV.Color := RGBToColor(11, 15, 24);
      LV.Font.Color := VkText;
      LV.Font.Name := 'Segoe UI';
      LV.ParentFont := False;
      LV.ParentColor := False;
      if ASkin <> nil then
        ASkin.RegisterListView(LV);
      StyleListViewNative(LV);
    end
    else if C is TEdit then
    begin
      E := TEdit(C);
      E.Color := RGBToColor(10, 14, 22);
      E.Font.Color := VkText;
      E.Font.Name := 'Segoe UI';
      E.ParentFont := False;
      E.ParentColor := False;
    end
    else if C is TRadioButton then
    begin
      TRadioButton(C).Color := VkSurface;
      TRadioButton(C).ParentColor := False;
      TRadioButton(C).Font.Color := VkText;
      TRadioButton(C).Font.Name := 'Segoe UI';
      TRadioButton(C).ParentFont := False;
      if ASkin <> nil then
        ASkin.RegisterThemedCtl(TWinControl(C));
      if TRadioButton(C).HandleAllocated then
        ApplyWinTheme(TRadioButton(C).Handle, '');
    end
    else if C is TCheckBox then
    begin
      TCheckBox(C).Color := VkSurface;
      TCheckBox(C).ParentColor := False;
      TCheckBox(C).Font.Color := VkText;
      TCheckBox(C).Font.Name := 'Segoe UI';
      TCheckBox(C).ParentFont := False;
      if ASkin <> nil then
        ASkin.RegisterThemedCtl(TWinControl(C));
      if TCheckBox(C).HandleAllocated then
        ApplyWinTheme(TCheckBox(C).Handle, '');
    end;

    if (C is TWinControl) and not (C is TPanel) then
      StyleControlsRecursive(TWinControl(C), AHeader, AAccent, ASkin);
  end;
end;

procedure ApplyDarkTheme(AForm: TCustomForm; AHeader: TPanel; AAccent: TPanel);
var
  Skin: TVkFormSkin;
begin
  if AForm = nil then Exit;
  AForm.Color := VkBg;
  AForm.DoubleBuffered := True;
  EnableDarkTitleBar(AForm);
  Skin := TVkFormSkin.Create(AForm);
  StyleControlsRecursive(AForm, AHeader, AAccent, Skin);
end;

end.
