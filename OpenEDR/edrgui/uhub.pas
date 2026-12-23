unit UHub;

{ ---------------------------------------------------------------------------
  UHub / THubForm - HydraDragon / VirusKov Next-Gen Security Command Center.

  Pure LCL/Win32 high-craft dark cybersecurity dashboard featuring:
  - Windows 11 DWM dark title bar + native rounded window corners
  - Animated rotating radar sweep + breathing shield aura core (40ms tick)
  - Custom vector geometric icons (zero ASCII glyphs, zero external deps)
  - Live pulsing telemetry equalizer bar
  - Hover-glow KPI cards with live semantic status pills
  - Switch-style quick control toggle buttons
  - Authentic VIRUSKOV wordmark integrated in the header
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Windows, Classes, SysUtils, Math, Forms, Controls, Graphics, StdCtrls, Buttons,
  ExtCtrls, UTheme;

type
  TNavIcon = (niNone, niScan, niQuar, niRep, niUpdate, niWeb);

  { TModernBtn - custom-painted vector-icon nav item or switch control }
  TModernBtn = class(TCustomControl)
  private
    FHover: Boolean;
    FDown: Boolean;
    FSidebar: Boolean;
    FActive: Boolean;
    FIsToggle: Boolean;
    FToggledOn: Boolean;
    FIcon: TNavIcon;
    FSubText: string;
    FAccentColor: TColor;
    procedure SetAccentColor(AValue: TColor);
    procedure SetActive(AValue: Boolean);
    procedure SetToggledOn(AValue: Boolean);
    procedure DrawVectorIcon(C: TCanvas; Cx, Cy: Integer; AClr: TColor);
  protected
    procedure Paint; override;
    procedure MouseEnter; override;
    procedure MouseLeave; override;
    procedure MouseDown(Button: TMouseButton; Shift: TShiftState; X, Y: Integer); override;
    procedure MouseUp(Button: TMouseButton; Shift: TShiftState; X, Y: Integer); override;
  public
    constructor Create(AOwner: TComponent); override;
    property Sidebar: Boolean read FSidebar write FSidebar;
    property Active: Boolean read FActive write SetActive;
    property IsToggle: Boolean read FIsToggle write FIsToggle;
    property ToggledOn: Boolean read FToggledOn write SetToggledOn;
    property Icon: TNavIcon read FIcon write FIcon;
    property SubText: string read FSubText write FSubText;
    property AccentColor: TColor read FAccentColor write SetAccentColor;
  end;

  { TStatusCard - glowing dark glass KPI card with hover border lift & pill }
  TStatusCard = class(TCustomControl)
  private
    FHover: Boolean;
    FTitle: string;
    FValue: string;
    FPillText: string;
    FHintText: string;
    FDotColor: TColor;
    procedure SetValue(const AValue: string);
    procedure SetPillText(const AValue: string);
    procedure SetDotColor(AValue: TColor);
  protected
    procedure Paint; override;
    procedure MouseEnter; override;
    procedure MouseLeave; override;
  public
    constructor Create(AOwner: TComponent); override;
    property Title: string read FTitle write FTitle;
    property Value: string read FValue write SetValue;
    property PillText: string read FPillText write SetPillText;
    property HintText: string read FHintText write FHintText;
    property DotColor: TColor read FDotColor write SetDotColor;
  end;

  { THubForm }
  THubForm = class(TForm)
  private
    FHeroBox: TPaintBox;
    FBtnExit: TSpeedButton;
    FAnimTimer: TTimer;
    FAnimPhase: Double;
    FPulseSamples: array[0..35] of Single;
    FPulseTick: Integer;
    FServiceCard: TStatusCard;
    FProtCard: TStatusCard;
    FMitmCard: TStatusCard;
    FCloudCard: TStatusCard;
    FBtnScan: TModernBtn;
    FBtnQuar: TModernBtn;
    FBtnRep: TModernBtn;
    FBtnUpdates: TModernBtn;
    FBtnWeb: TModernBtn;
    FBtnPause: TModernBtn;
    FBtnMitm: TModernBtn;
    FBtnCloud: TModernBtn;
    FServiceText: string;
    FProtText: string;
    FMitmText: string;
    FCloudText: string;
    FHeroState: Integer; // 0 = checking, 1 = protected, 2 = paused, 3 = offline
    procedure Forward(Sender: TObject);
    procedure AnimTick(Sender: TObject);
    procedure HeroPaint(Sender: TObject);
    procedure ExitClick(Sender: TObject);
    procedure SidebarPaint(Sender: TObject);
    procedure EnableWin11Effects;
    function StatusColor(const AText: string; APositiveIsGreen: Boolean): TColor;
    function PillForStatus(const AText: string): string;
    function MakeNavBtn(AParent: TWinControl; const ACaption, ASub: string;
      AIcon: TNavIcon; ATop, ATag: Integer; AActive: Boolean = False): TModernBtn;
    function MakeToggleBtn(AParent: TWinControl; const ACaption, ASub: string;
      ALeft, ATop, AWidth, ATag: Integer; AAccent: TColor): TModernBtn;
    function MakeCard(AParent: TWinControl; const ATitle, AInitial, AHint: string;
      ALeft, ATop, AWidth: Integer; ADotColor: TColor): TStatusCard;
  protected
    procedure CreateHandle; override;
  public
    OnRequestExit: TNotifyEvent;
    OnOpenScanner: TNotifyEvent;
    OnOpenQuarantine: TNotifyEvent;
    OnOpenReputation: TNotifyEvent;
    OnCheckUpdates: TNotifyEvent;
    OnTogglePause: TNotifyEvent;
    OnToggleMitm: TNotifyEvent;
    OnToggleCloudWait: TNotifyEvent;
    OnOpenWebConsole: TNotifyEvent;
    constructor Create(AOwner: TComponent); override;
    destructor Destroy; override;
    procedure SetStatus(const AService, AProtection, AMitm, ACloud: string);
  end;

implementation

const
  DWMWA_USE_IMMERSIVE_DARK_MODE_20 = 20;
  DWMWA_USE_IMMERSIVE_DARK_MODE_19 = 19;
  DWMWA_WINDOW_CORNER_PREFERENCE   = 33;
  DWMWCP_ROUND                     = 2;

type
  TDwmSetWindowAttribute = function(hwnd: HWND; dwAttribute: DWORD;
    pvAttribute: Pointer; cbAttribute: DWORD): HRESULT; stdcall;

function BgDeep: TColor; inline; begin Result := RGBToColor(7, 10, 16); end;
function SidebarBg: TColor; inline; begin Result := RGBToColor(10, 14, 22); end;
function CardBg: TColor; inline; begin Result := RGBToColor(14, 19, 30); end;
function CardHoverBg: TColor; inline; begin Result := RGBToColor(19, 26, 40); end;
function CardDownBg: TColor; inline; begin Result := RGBToColor(11, 15, 24); end;
function LineClr: TColor; inline; begin Result := RGBToColor(28, 37, 54); end;
function TxtMain: TColor; inline; begin Result := RGBToColor(244, 247, 252); end;
function TxtSub: TColor; inline; begin Result := RGBToColor(148, 163, 184); end;
function TxtDim: TColor; inline; begin Result := RGBToColor(92, 108, 132); end;
function ClrCyan: TColor; inline; begin Result := RGBToColor(14, 165, 233); end;
function ClrEmerald: TColor; inline; begin Result := RGBToColor(16, 185, 129); end;
function ClrAmber: TColor; inline; begin Result := RGBToColor(245, 158, 11); end;
function ClrCrimson: TColor; inline; begin Result := RGBToColor(255, 36, 56); end;

function Mix(C1, C2: TColor; T: Single): TColor;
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

procedure FillVGrad(C: TCanvas; const R: TRect; CTop, CBtm: TColor);
var
  Y, H: Integer;
  T: Single;
begin
  H := R.Bottom - R.Top;
  if H <= 1 then Exit;
  C.Pen.Style := psSolid;
  C.Pen.Width := 1;
  for Y := 0 to H - 1 do
  begin
    T := Y / (H - 1);
    C.Pen.Color := Mix(CTop, CBtm, T);
    C.MoveTo(R.Left, R.Top + Y);
    C.LineTo(R.Right, R.Top + Y);
  end;
end;

{ TModernBtn }

constructor TModernBtn.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  ControlStyle := ControlStyle + [csOpaque, csClickEvents, csDoubleClicks] - [csAcceptsControls];
  Cursor := crHandPoint;
  Width := 200;
  Height := 48;
  FAccentColor := ClrCyan;
  FIcon := niNone;
  TabStop := False;
end;

procedure TModernBtn.SetAccentColor(AValue: TColor);
begin
  if FAccentColor = AValue then Exit;
  FAccentColor := AValue;
  Invalidate;
end;

procedure TModernBtn.SetActive(AValue: Boolean);
begin
  if FActive = AValue then Exit;
  FActive := AValue;
  Invalidate;
end;

procedure TModernBtn.SetToggledOn(AValue: Boolean);
begin
  if FToggledOn = AValue then Exit;
  FToggledOn := AValue;
  Invalidate;
end;

procedure TModernBtn.MouseEnter;
begin
  inherited MouseEnter;
  FHover := True;
  Invalidate;
end;

procedure TModernBtn.MouseLeave;
begin
  inherited MouseLeave;
  FHover := False;
  FDown := False;
  Invalidate;
end;

procedure TModernBtn.MouseDown(Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
begin
  inherited MouseDown(Button, Shift, X, Y);
  if Button = mbLeft then
  begin
    FDown := True;
    Invalidate;
  end;
end;

procedure TModernBtn.MouseUp(Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
begin
  inherited MouseUp(Button, Shift, X, Y);
  if FDown then
  begin
    FDown := False;
    Invalidate;
  end;
end;

procedure TModernBtn.DrawVectorIcon(C: TCanvas; Cx, Cy: Integer; AClr: TColor);
var
  Pts: array[0..5] of TPoint;
begin
  C.Pen.Color := AClr;
  C.Pen.Width := 2;
  C.Brush.Style := bsClear;
  case FIcon of
    niScan:
      begin
        // Radar scope target
        C.Ellipse(Cx - 8, Cy - 8, Cx + 8, Cy + 8);
        C.MoveTo(Cx, Cy);
        C.LineTo(Cx + 5, Cy - 5);
        C.Brush.Style := bsSolid;
        C.Brush.Color := AClr;
        C.Ellipse(Cx - 2, Cy - 2, Cx + 2, Cy + 2);
      end;
    niQuar:
      begin
        // Vault / shield cube
        Pts[0] := Point(Cx, Cy - 8);
        Pts[1] := Point(Cx + 7, Cy - 4);
        Pts[2] := Point(Cx + 6, Cy + 3);
        Pts[3] := Point(Cx, Cy + 8);
        Pts[4] := Point(Cx - 6, Cy + 3);
        Pts[5] := Point(Cx - 7, Cy - 4);
        C.Polygon(Pts);
        C.MoveTo(Cx, Cy - 3);
        C.LineTo(Cx, Cy + 3);
      end;
    niRep:
      begin
        // Cloud reputation node
        C.RoundRect(Cx - 8, Cy - 3, Cx + 8, Cy + 6, 6, 6);
        C.Ellipse(Cx - 5, Cy - 7, Cx + 4, Cy + 2);
      end;
    niUpdate:
      begin
        // Sync ring + upward chevron
        C.Ellipse(Cx - 7, Cy - 7, Cx + 7, Cy + 7);
        C.MoveTo(Cx, Cy + 4);
        C.LineTo(Cx, Cy - 3);
        C.MoveTo(Cx - 3, Cy);
        C.LineTo(Cx, Cy - 3);
        C.LineTo(Cx + 3, Cy);
      end;
    niWeb:
      begin
        // Console window frame
        C.RoundRect(Cx - 8, Cy - 6, Cx + 8, Cy + 6, 3, 3);
        C.MoveTo(Cx - 8, Cy - 2);
        C.LineTo(Cx + 8, Cy - 2);
        C.MoveTo(Cx - 4, Cy + 2);
        C.LineTo(Cx - 1, Cy + 2);
      end;
  else
    ;
  end;
  C.Brush.Style := bsClear;
end;

procedure TModernBtn.Paint;
var
  FillClr, EdgeClr, CapClr, IcClr, SwBg, SwKnob: TColor;
  SwX, SwY, Ty: Integer;
begin
  Canvas.Brush.Style := bsSolid;
  if FSidebar then
    Canvas.Brush.Color := SidebarBg
  else
    Canvas.Brush.Color := BgDeep;
  Canvas.FillRect(ClientRect);

  if FSidebar then
  begin
    if FDown then FillClr := CardDownBg
    else if FActive then FillClr := Mix(SidebarBg, FAccentColor, 0.14)
    else if FHover then FillClr := CardHoverBg
    else FillClr := SidebarBg;

    if FActive then EdgeClr := Mix(LineClr, FAccentColor, 0.55)
    else if FHover then EdgeClr := Mix(LineClr, FAccentColor, 0.25)
    else EdgeClr := SidebarBg;

    if FActive then begin CapClr := TxtMain; IcClr := FAccentColor; end
    else if FHover then begin CapClr := TxtMain; IcClr := TxtMain; end
    else begin CapClr := TxtSub; IcClr := TxtDim; end;
  end
  else
  begin
    if FDown then FillClr := CardDownBg
    else if FHover then FillClr := CardHoverBg
    else FillClr := CardBg;

    if FHover then EdgeClr := Mix(LineClr, FAccentColor, 0.70)
    else if FToggledOn then EdgeClr := Mix(LineClr, FAccentColor, 0.40)
    else EdgeClr := LineClr;

    CapClr := TxtMain;
    IcClr := FAccentColor;
  end;

  Canvas.Brush.Color := FillClr;
  Canvas.Pen.Color := EdgeClr;
  Canvas.Pen.Width := 1;
  Canvas.RoundRect(0, 0, Width - 1, Height - 1, 11, 11);

  if FSidebar and FActive then
  begin
    // Glowing active pill on left edge
    Canvas.Brush.Color := FAccentColor;
    Canvas.Pen.Color := FAccentColor;
    Canvas.RoundRect(2, 11, 5, Height - 11, 3, 3);
  end;

  if FSidebar and (FIcon <> niNone) then
    DrawVectorIcon(Canvas, 26, Height div 2, IcClr);

  Canvas.Brush.Style := bsClear;
  Canvas.Font.Name := 'Segoe UI';

  if FSidebar then
  begin
    Canvas.Font.Height := -13;
    if FActive then Canvas.Font.Style := [fsBold] else Canvas.Font.Style := [];
    Canvas.Font.Color := CapClr;
    Canvas.TextOut(46, 8, Caption);
    if FSubText <> '' then
    begin
      Canvas.Font.Height := -10;
      Canvas.Font.Style := [];
      Canvas.Font.Color := TxtDim;
      Canvas.TextOut(46, 27, FSubText);
    end;
  end
  else if FIsToggle then
  begin
    Canvas.Font.Height := -12;
    Canvas.Font.Style := [fsBold];
    Canvas.Font.Color := CapClr;
    Canvas.TextOut(14, 9, Caption);
    if FSubText <> '' then
    begin
      Canvas.Font.Height := -10;
      Canvas.Font.Style := [];
      Canvas.Font.Color := TxtDim;
      Canvas.TextOut(14, 27, FSubText);
    end;

    // Sleek iOS/Win11 pill toggle switch on the right
    SwX := Width - 52;
    SwY := (Height - 22) div 2;
    if FToggledOn then
    begin
      SwBg := FAccentColor;
      SwKnob := clWhite;
    end
    else
    begin
      SwBg := RGBToColor(30, 38, 54);
      SwKnob := RGBToColor(148, 163, 184);
    end;
    Canvas.Brush.Style := bsSolid;
    Canvas.Brush.Color := SwBg;
    Canvas.Pen.Color := Mix(SwBg, clWhite, 0.15);
    Canvas.RoundRect(SwX, SwY, SwX + 38, SwY + 22, 11, 11);
    Canvas.Brush.Color := SwKnob;
    Canvas.Pen.Color := SwKnob;
    if FToggledOn then
      Canvas.Ellipse(SwX + 19, SwY + 3, SwX + 35, SwY + 19)
    else
      Canvas.Ellipse(SwX + 3, SwY + 3, SwX + 19, SwY + 19);
  end
  else
  begin
    Canvas.Font.Height := -12;
    Canvas.Font.Style := [fsBold];
    Canvas.Font.Color := CapClr;
    Ty := (Height - Canvas.TextHeight(Caption)) div 2;
    Canvas.TextOut((Width - Canvas.TextWidth(Caption)) div 2, Ty, Caption);
  end;
end;

{ TStatusCard }

constructor TStatusCard.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  ControlStyle := ControlStyle + [csOpaque] - [csAcceptsControls];
  Width := 286;
  Height := 88;
  FDotColor := ClrCyan;
  FPillText := 'ONLINE';
end;

procedure TStatusCard.SetValue(const AValue: string);
begin
  if FValue = AValue then Exit;
  FValue := AValue;
  Invalidate;
end;

procedure TStatusCard.SetPillText(const AValue: string);
begin
  if FPillText = AValue then Exit;
  FPillText := AValue;
  Invalidate;
end;

procedure TStatusCard.SetDotColor(AValue: TColor);
begin
  if FDotColor = AValue then Exit;
  FDotColor := AValue;
  Invalidate;
end;

procedure TStatusCard.MouseEnter;
begin
  inherited MouseEnter;
  FHover := True;
  Invalidate;
end;

procedure TStatusCard.MouseLeave;
begin
  inherited MouseLeave;
  FHover := False;
  Invalidate;
end;

procedure TStatusCard.Paint;
var
  Bg, Edge: TColor;
  PillW: Integer;
begin
  Canvas.Brush.Style := bsSolid;
  Canvas.Brush.Color := BgDeep;
  Canvas.FillRect(ClientRect);

  if FHover then
  begin
    Bg := CardHoverBg;
    Edge := Mix(LineClr, FDotColor, 0.72);
  end
  else
  begin
    Bg := CardBg;
    Edge := Mix(LineClr, FDotColor, 0.22);
  end;

  Canvas.Brush.Color := Bg;
  Canvas.Pen.Color := Edge;
  Canvas.Pen.Width := 1;
  Canvas.RoundRect(0, 0, Width - 1, Height - 1, 13, 13);

  // Top glowing accent strip
  Canvas.Brush.Color := FDotColor;
  Canvas.Pen.Color := FDotColor;
  Canvas.RoundRect(16, 1, 78, 3, 2, 2);

  // Uppercase micro title
  Canvas.Brush.Style := bsClear;
  Canvas.Font.Name := 'Segoe UI';
  Canvas.Font.Height := -10;
  Canvas.Font.Style := [fsBold];
  Canvas.Font.Color := TxtDim;
  Canvas.TextOut(16, 14, UpperCase(FTitle));

  // Status pill badge on top-right
  Canvas.Font.Height := -9;
  Canvas.Font.Style := [fsBold];
  PillW := Canvas.TextWidth(FPillText) + 18;
  Canvas.Brush.Style := bsSolid;
  Canvas.Brush.Color := Mix(Bg, FDotColor, 0.20);
  Canvas.Pen.Color := Mix(Bg, FDotColor, 0.55);
  Canvas.RoundRect(Width - PillW - 14, 12, Width - 14, 30, 9, 9);
  Canvas.Brush.Color := FDotColor;
  Canvas.Pen.Color := FDotColor;
  Canvas.Ellipse(Width - PillW - 7, 18, Width - PillW - 1, 24);
  Canvas.Brush.Style := bsClear;
  Canvas.Font.Color := Mix(FDotColor, clWhite, 0.35);
  Canvas.TextOut(Width - PillW + 2, 14, FPillText);

  // Main value
  Canvas.Font.Height := -18;
  Canvas.Font.Style := [fsBold];
  Canvas.Font.Color := TxtMain;
  Canvas.TextOut(16, 36, FValue);

  // Hint footer
  if FHintText <> '' then
  begin
    Canvas.Font.Height := -10;
    Canvas.Font.Style := [];
    Canvas.Font.Color := TxtSub;
    Canvas.TextOut(16, 63, FHintText);
  end;
end;

{ THubForm }

procedure THubForm.EnableWin11Effects;
var
  Lib: HMODULE;
  Fn: TDwmSetWindowAttribute;
  DarkVal, RoundVal: DWORD;
begin
  if not HandleAllocated then Exit;
  Lib := LoadLibrary('dwmapi.dll');
  if Lib <> 0 then
  try
    Pointer(Fn) := GetProcAddress(Lib, 'DwmSetWindowAttribute');
    if Assigned(Fn) then
    begin
      DarkVal := 1;
      if Failed(Fn(Handle, DWMWA_USE_IMMERSIVE_DARK_MODE_20, @DarkVal, SizeOf(DarkVal))) then
        Fn(Handle, DWMWA_USE_IMMERSIVE_DARK_MODE_19, @DarkVal, SizeOf(DarkVal));
      RoundVal := DWMWCP_ROUND;
      Fn(Handle, DWMWA_WINDOW_CORNER_PREFERENCE, @RoundVal, SizeOf(RoundVal));
    end;
  finally
    FreeLibrary(Lib);
  end;
end;

procedure THubForm.CreateHandle;
begin
  inherited CreateHandle;
  EnableWin11Effects;
end;

function THubForm.StatusColor(const AText: string; APositiveIsGreen: Boolean): TColor;
var
  S: string;
begin
  S := LowerCase(AText);
  if (Pos('run', S) > 0) or (Pos('active', S) > 0) or (Pos('enable', S) > 0) or
     (Pos('protect', S) > 0) or (Pos('online', S) > 0) then
  begin
    if APositiveIsGreen then Result := ClrEmerald else Result := ClrCyan;
  end
  else if (Pos('pause', S) > 0) or (Pos('wait', S) > 0) or (Pos('check', S) > 0) then
    Result := ClrAmber
  else if (Pos('off', S) > 0) or (Pos('stop', S) > 0) or (Pos('not ', S) > 0) or
          (Pos('error', S) > 0) then
    Result := ClrCrimson
  else if (Pos('disable', S) > 0) then
    Result := TxtDim
  else
    Result := ClrCyan;
end;

function THubForm.PillForStatus(const AText: string): string;
var
  S: string;
begin
  S := LowerCase(AText);
  if (Pos('run', S) > 0) or (Pos('active', S) > 0) or (Pos('enable', S) > 0) then
    Result := 'ONLINE'
  else if (Pos('pause', S) > 0) then
    Result := 'PAUSED'
  else if (Pos('stop', S) > 0) or (Pos('off', S) > 0) or (Pos('not ', S) > 0) then
    Result := 'OFFLINE'
  else if (Pos('disable', S) > 0) then
    Result := 'OFF'
  else
    Result := 'SYNC';
end;

procedure THubForm.AnimTick(Sender: TObject);
var
  i: Integer;
  Target: Single;
begin
  FAnimPhase := FAnimPhase + 0.09;
  if FAnimPhase > Pi * 200 then
    FAnimPhase := 0;

  Inc(FPulseTick);
  if (FPulseTick mod 3) = 0 then
  begin
    for i := Low(FPulseSamples) to High(FPulseSamples) - 1 do
      FPulseSamples[i] := FPulseSamples[i + 1];
    case FHeroState of
      1: Target := 0.45 + 0.35 * Abs(Sin(FAnimPhase * 1.4)) + 0.18 * ((FPulseTick * 37 mod 10) / 10);
      2: Target := 0.22 + 0.10 * Abs(Sin(FAnimPhase));
      3: Target := 0.10 + 0.05 * Abs(Sin(FAnimPhase * 2));
    else
      Target := 0.30 + 0.25 * Abs(Sin(FAnimPhase * 2.1));
    end;
    FPulseSamples[High(FPulseSamples)] := Target;
  end;

  if FHeroBox <> nil then
    FHeroBox.Invalidate;
end;

procedure THubForm.SidebarPaint(Sender: TObject);
var
  PB: TPaintBox;
  Pts: array[0..5] of TPoint;
begin
  PB := TPaintBox(Sender);
  FillVGrad(PB.Canvas, PB.ClientRect, RGBToColor(11, 15, 24), RGBToColor(7, 9, 14));

  // Geometric brand shield mark
  PB.Canvas.Brush.Style := bsSolid;
  PB.Canvas.Brush.Color := Mix(SidebarBg, ClrCrimson, 0.22);
  PB.Canvas.Pen.Color := ClrCrimson;
  PB.Canvas.Pen.Width := 2;
  Pts[0] := Point(34, 18);
  Pts[1] := Point(49, 25);
  Pts[2] := Point(47, 41);
  Pts[3] := Point(34, 51);
  Pts[4] := Point(21, 41);
  Pts[5] := Point(19, 25);
  PB.Canvas.Polygon(Pts);

  // Inner blade slash inside emblem
  PB.Canvas.Pen.Color := clWhite;
  PB.Canvas.Pen.Width := 2;
  PB.Canvas.MoveTo(28, 39);
  PB.Canvas.LineTo(39, 28);

  PB.Canvas.Brush.Style := bsClear;
  PB.Canvas.Font.Name := 'Segoe UI';
  PB.Canvas.Font.Height := -15;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := TxtMain;
  PB.Canvas.TextOut(58, 18, 'HydraDragon');

  PB.Canvas.Font.Height := -9;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := ClrCrimson;
  PB.Canvas.TextOut(58, 39, 'SECURITY CENTER');

  // Navigation section label
  PB.Canvas.Font.Height := -9;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := TxtDim;
  PB.Canvas.TextOut(20, 82, 'COMMAND MODULES');

  // Crisp right separator
  PB.Canvas.Pen.Width := 1;
  PB.Canvas.Pen.Color := LineClr;
  PB.Canvas.MoveTo(PB.Width - 1, 0);
  PB.Canvas.LineTo(PB.Width - 1, PB.Height);

  // Footer kernel self-protect card
  PB.Canvas.Brush.Style := bsSolid;
  PB.Canvas.Brush.Color := CardBg;
  PB.Canvas.Pen.Color := Mix(LineClr, ClrEmerald, 0.35);
  PB.Canvas.RoundRect(16, PB.Height - 66, PB.Width - 16, PB.Height - 16, 11, 11);
  PB.Canvas.Brush.Color := ClrEmerald;
  PB.Canvas.Pen.Color := ClrEmerald;
  PB.Canvas.Ellipse(28, PB.Height - 46, 36, PB.Height - 38);
  PB.Canvas.Brush.Style := bsClear;
  PB.Canvas.Font.Height := -11;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := TxtMain;
  PB.Canvas.TextOut(44, PB.Height - 52, 'Kernel Self-Protect');
  PB.Canvas.Font.Height := -9;
  PB.Canvas.Font.Style := [];
  PB.Canvas.Font.Color := TxtDim;
  PB.Canvas.TextOut(44, PB.Height - 35, 'OwlyShield Driver Armed');
end;

procedure THubForm.HeroPaint(Sender: TObject);
var
  PB: TPaintBox;
  RingClr: TColor;
  HeadText, SubText, PillText: string;
  Cx, Cy, i, PillW, Rad, BarX, BarW, BarH, BaseY: Integer;
  Angle, Breath, X1, Y1, X2, Y2: Double;
  ShieldPts: array[0..5] of TPoint;
begin
  PB := TPaintBox(Sender);
  PB.Canvas.Brush.Style := bsSolid;
  PB.Canvas.Brush.Color := BgDeep;
  PB.Canvas.FillRect(PB.ClientRect);

  case FHeroState of
    1: begin
      RingClr := ClrEmerald;
      HeadText := 'System Actively Protected';
      SubText := 'Kernel EDR, real-time behavioral shield, and cloud reputation are online.';
      PillText := 'ALL SHIELDS ONLINE';
    end;
    2: begin
      RingClr := ClrAmber;
      HeadText := 'Protection Suspended';
      SubText := 'Real-time threat blocking is paused. Resume protection to stay safe.';
      PillText := 'PAUSED BY USER';
    end;
    3: begin
      RingClr := ClrCrimson;
      HeadText := 'EDR Service Offline';
      SubText := 'Background protection daemon is stopped. Start the service from tray menu.';
      PillText := 'ACTION REQUIRED';
    end;
  else
    RingClr := ClrCyan;
    HeadText := 'Initializing Security Core...';
    SubText := 'Connecting to HydraDragon EDR agent and verifying active defense layers.';
    PillText := 'CALIBRATING';
  end;

  // Main hero command card with soft inner glow
  PB.Canvas.Brush.Color := Mix(CardBg, RingClr, 0.07);
  PB.Canvas.Pen.Color := Mix(LineClr, RingClr, 0.50);
  PB.Canvas.Pen.Width := 1;
  PB.Canvas.RoundRect(0, 0, PB.Width - 1, PB.Height - 1, 16, 16);

  // Subtle top neon trim
  PB.Canvas.Brush.Color := RingClr;
  PB.Canvas.Pen.Color := RingClr;
  PB.Canvas.RoundRect(26, 1, 180, 4, 2, 2);

  // Center of the animated radar core
  Cx := 78;
  Cy := PB.Height div 2;
  Breath := 0.5 + 0.5 * Sin(FAnimPhase * 1.15);

  // Outer breathing aura halo
  Rad := Round(50 + Breath * 5);
  PB.Canvas.Brush.Color := Mix(CardBg, RingClr, 0.09 + 0.08 * Breath);
  PB.Canvas.Pen.Color := Mix(CardBg, RingClr, 0.35 + 0.25 * Breath);
  PB.Canvas.Pen.Width := 1;
  PB.Canvas.Ellipse(Cx - Rad, Cy - Rad, Cx + Rad, Cy + Rad);

  // Orbital telemetry tick marks (24 notches around the radar)
  for i := 0 to 23 do
  begin
    Angle := (i * Pi * 2) / 24 + FAnimPhase * 0.12;
    X1 := Cx + Cos(Angle) * 43;
    Y1 := Cy + Sin(Angle) * 43;
    X2 := Cx + Cos(Angle) * (46 + Ord((i mod 6) = 0) * 3);
    Y2 := Cy + Sin(Angle) * (46 + Ord((i mod 6) = 0) * 3);
    if (i mod 6) = 0 then
      PB.Canvas.Pen.Color := RingClr
    else
      PB.Canvas.Pen.Color := Mix(CardBg, RingClr, 0.45);
    PB.Canvas.Pen.Width := 1;
    PB.Canvas.MoveTo(Round(X1), Round(Y1));
    PB.Canvas.LineTo(Round(X2), Round(Y2));
  end;

  // Rotating radar sweep beam line
  Angle := FAnimPhase * 0.85;
  PB.Canvas.Pen.Color := Mix(RingClr, clWhite, 0.35);
  PB.Canvas.Pen.Width := 2;
  PB.Canvas.MoveTo(Cx, Cy);
  PB.Canvas.LineTo(Round(Cx + Cos(Angle) * 41), Round(Cy + Sin(Angle) * 41));

  // Inner solid shield core
  PB.Canvas.Brush.Color := Mix(CardBg, RingClr, 0.22);
  PB.Canvas.Pen.Color := RingClr;
  PB.Canvas.Pen.Width := 2;
  PB.Canvas.Ellipse(Cx - 30, Cy - 30, Cx + 30, Cy + 30);

  PB.Canvas.Brush.Color := RingClr;
  PB.Canvas.Pen.Color := RingClr;
  ShieldPts[0] := Point(Cx, Cy - 19);
  ShieldPts[1] := Point(Cx + 15, Cy - 12);
  ShieldPts[2] := Point(Cx + 13, Cy + 6);
  ShieldPts[3] := Point(Cx, Cy + 18);
  ShieldPts[4] := Point(Cx - 13, Cy + 6);
  ShieldPts[5] := Point(Cx - 15, Cy - 12);
  PB.Canvas.Polygon(ShieldPts);

  // White check / pause / alert glyph
  PB.Canvas.Pen.Color := clWhite;
  PB.Canvas.Pen.Width := 3;
  if FHeroState = 1 then
  begin
    PB.Canvas.MoveTo(Cx - 7, Cy + 1);
    PB.Canvas.LineTo(Cx - 1, Cy + 7);
    PB.Canvas.LineTo(Cx + 9, Cy - 6);
  end
  else if FHeroState = 2 then
  begin
    PB.Canvas.MoveTo(Cx - 4, Cy - 7);
    PB.Canvas.LineTo(Cx - 4, Cy + 7);
    PB.Canvas.MoveTo(Cx + 4, Cy - 7);
    PB.Canvas.LineTo(Cx + 4, Cy + 7);
  end
  else
  begin
    PB.Canvas.MoveTo(Cx, Cy - 8);
    PB.Canvas.LineTo(Cx, Cy + 2);
    PB.Canvas.MoveTo(Cx, Cy + 7);
    PB.Canvas.LineTo(Cx, Cy + 9);
  end;

  // Status pill
  PB.Canvas.Brush.Style := bsSolid;
  PB.Canvas.Font.Name := 'Segoe UI';
  PB.Canvas.Font.Height := -9;
  PB.Canvas.Font.Style := [fsBold];
  PillW := PB.Canvas.TextWidth(PillText) + 22;
  PB.Canvas.Brush.Color := Mix(CardBg, RingClr, 0.22);
  PB.Canvas.Pen.Color := Mix(CardBg, RingClr, 0.60);
  PB.Canvas.Pen.Width := 1;
  PB.Canvas.RoundRect(150, 22, 150 + PillW, 42, 10, 10);
  PB.Canvas.Brush.Style := bsClear;
  PB.Canvas.Font.Color := Mix(RingClr, clWhite, 0.35);
  PB.Canvas.TextOut(161, 25, PillText);

  // Headline & subtitle
  PB.Canvas.Font.Height := -23;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := TxtMain;
  PB.Canvas.TextOut(150, 48, HeadText);

  PB.Canvas.Font.Height := -11;
  PB.Canvas.Font.Style := [];
  PB.Canvas.Font.Color := TxtSub;
  PB.Canvas.TextOut(150, 80, SubText);

  // Live animated telemetry equalizer bar at bottom-right of hero
  BaseY := PB.Height - 16;
  BarW := 6;
  BarX := 150;
  PB.Canvas.Brush.Style := bsSolid;
  for i := Low(FPulseSamples) to High(FPulseSamples) do
  begin
    BarH := Round(4 + FPulseSamples[i] * 20);
    PB.Canvas.Brush.Color := Mix(CardBg, RingClr, 0.35 + FPulseSamples[i] * 0.65);
    PB.Canvas.Pen.Color := PB.Canvas.Brush.Color;
    PB.Canvas.RoundRect(BarX + i * (BarW + 3), BaseY - BarH, BarX + i * (BarW + 3) + BarW, BaseY, 2, 2);
  end;

  PB.Canvas.Brush.Style := bsClear;
  PB.Canvas.Font.Height := -9;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := TxtDim;
  PB.Canvas.TextOut(BarX + 36 * (BarW + 3) + 8, BaseY - 14, 'LIVE TELEMETRY');

  // Authentic VIRUSKOV logo at top-right
  DrawVirusKovLogo(
    PB.Canvas,
    Classes.Rect(PB.Width - 176, 14, PB.Width - 48, 56),
    Mix(CardBg, RingClr, 0.07)
  );
end;

procedure THubForm.ExitClick(Sender: TObject);
begin
  if Assigned(OnRequestExit) then
    OnRequestExit(Self)
  else
    Close;
end;

function THubForm.MakeNavBtn(AParent: TWinControl; const ACaption, ASub: string;
  AIcon: TNavIcon; ATop, ATag: Integer; AActive: Boolean): TModernBtn;
begin
  Result := TModernBtn.Create(Self);
  Result.Parent := AParent;
  Result.Left := 14;
  Result.Top := ATop;
  Result.Width := 220;
  Result.Height := 52;
  Result.Caption := ACaption;
  Result.SubText := ASub;
  Result.Icon := AIcon;
  Result.Sidebar := True;
  Result.Active := AActive;
  Result.AccentColor := ClrCrimson;
  Result.Tag := ATag;
  Result.OnClick := @Forward;
end;

function THubForm.MakeToggleBtn(AParent: TWinControl; const ACaption, ASub: string;
  ALeft, ATop, AWidth, ATag: Integer; AAccent: TColor): TModernBtn;
begin
  Result := TModernBtn.Create(Self);
  Result.Parent := AParent;
  Result.Left := ALeft;
  Result.Top := ATop;
  Result.Width := AWidth;
  Result.Height := 50;
  Result.Caption := ACaption;
  Result.SubText := ASub;
  Result.IsToggle := True;
  Result.FToggledOn := False;
  Result.AccentColor := AAccent;
  Result.Tag := ATag;
  Result.OnClick := @Forward;
end;

function THubForm.MakeCard(AParent: TWinControl; const ATitle, AInitial, AHint: string;
  ALeft, ATop, AWidth: Integer; ADotColor: TColor): TStatusCard;
begin
  Result := TStatusCard.Create(Self);
  Result.Parent := AParent;
  Result.Left := ALeft;
  Result.Top := ATop;
  Result.Width := AWidth;
  Result.Height := 88;
  Result.Title := ATitle;
  Result.Value := AInitial;
  Result.HintText := AHint;
  Result.DotColor := ADotColor;
  Result.PillText := PillForStatus(AInitial);
end;

constructor THubForm.Create(AOwner: TComponent);
var
  SidePnl, MainPnl: TPanel;
  SidePaint: TPaintBox;
  SecLbl, FooterLbl: TLabel;
  i: Integer;
begin
  inherited CreateNew(AOwner);
  Caption := 'HydraDragon Antivirus';
  Width := 920;
  Height := 580;
  Position := poScreenCenter;
  Constraints.MinWidth := 880;
  Constraints.MinHeight := 540;
  Color := BgDeep;
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  Font.Color := TxtMain;
  ShowInTaskBar := stAlways;
  BorderStyle := bsSingle;
  DoubleBuffered := True;

  FServiceText := 'Checking...';
  FProtText := 'Active';
  FMitmText := 'Disabled';
  FCloudText := 'Enabled';
  FHeroState := 0;
  FAnimPhase := 0;
  FPulseTick := 0;
  for i := Low(FPulseSamples) to High(FPulseSamples) do
    FPulseSamples[i] := 0.25 + 0.15 * Abs(Sin(i * 0.4));

  // Left sleek glass navigation rail
  SidePnl := TPanel.Create(Self);
  SidePnl.Parent := Self;
  SidePnl.Align := alLeft;
  SidePnl.Width := 248;
  SidePnl.BevelOuter := bvNone;
  SidePnl.Color := SidebarBg;
  SidePnl.ParentColor := False;
  SidePnl.DoubleBuffered := True;

  SidePaint := TPaintBox.Create(Self);
  SidePaint.Parent := SidePnl;
  SidePaint.Align := alClient;
  SidePaint.OnPaint := @SidebarPaint;

  FBtnScan := MakeNavBtn(SidePnl, 'Scanner', 'Deep file & registry scan', niScan, 102, 1, True);
  FBtnQuar := MakeNavBtn(SidePnl, 'Quarantine', 'Isolated threats & exclusions', niQuar, 160, 2);
  FBtnRep := MakeNavBtn(SidePnl, 'File Reputation', 'Cloud & local verdict engine', niRep, 218, 3);
  FBtnUpdates := MakeNavBtn(SidePnl, 'Update Center', 'Engine & rule definitions', niUpdate, 276, 4);
  FBtnWeb := MakeNavBtn(SidePnl, 'Web Console', 'SOC analytics in browser', niWeb, 334, 5);

  // Main command center surface
  MainPnl := TPanel.Create(Self);
  MainPnl.Parent := Self;
  MainPnl.Align := alClient;
  MainPnl.BevelOuter := bvNone;
  MainPnl.Color := BgDeep;
  MainPnl.ParentColor := False;
  MainPnl.DoubleBuffered := True;

  // Animated Radar Core Hero
  FHeroBox := TPaintBox.Create(Self);
  FHeroBox.Parent := MainPnl;
  FHeroBox.Left := 24;
  FHeroBox.Top := 24;
  FHeroBox.Width := 624;
  FHeroBox.Height := 146;
  FHeroBox.OnPaint := @HeroPaint;

  // Keep an explicit close control beside the VirusKov wordmark.
  FBtnExit := TSpeedButton.Create(Self);
  FBtnExit.Parent := MainPnl;
  FBtnExit.SetBounds(MainPnl.ClientWidth - 48, 18, 32, 30);
  FBtnExit.Anchors := [akTop, akRight];
  FBtnExit.Caption := '×';
  FBtnExit.Font.Name := 'Segoe UI';
  FBtnExit.Font.Height := -18;
  FBtnExit.Font.Style := [fsBold];
  FBtnExit.Font.Color := ClrCrimson;
  FBtnExit.Flat := True;
  FBtnExit.ShowHint := True;
  FBtnExit.Hint := 'Exit dashboard';
  FBtnExit.OnClick := @ExitClick;

  // 2x2 glowing KPI grid
  FServiceCard := MakeCard(MainPnl, 'EDR Service', FServiceText, 'Core telemetry daemon', 24, 188, 302, ClrCyan);
  FProtCard := MakeCard(MainPnl, 'Real-Time Shield', FProtText, 'Behavioral & file guard', 346, 188, 302, ClrEmerald);
  FMitmCard := MakeCard(MainPnl, 'MITM Inspection', FMitmText, 'HTTPS traffic scanner', 24, 290, 302, TxtDim);
  FCloudCard := MakeCard(MainPnl, 'Cloud Wait Mode', FCloudText, 'Pre-allow cloud verdict hold', 346, 290, 302, ClrCyan);

  // Quick protection switch controls
  SecLbl := TLabel.Create(Self);
  SecLbl.Parent := MainPnl;
  SecLbl.Left := 24;
  SecLbl.Top := 398;
  SecLbl.Caption := 'DEFENSE SWITCHES';
  SecLbl.Font.Name := 'Segoe UI';
  SecLbl.Font.Height := -9;
  SecLbl.Font.Style := [fsBold];
  SecLbl.Font.Color := TxtDim;
  SecLbl.ParentColor := False;
  SecLbl.ParentFont := False;

  FBtnPause := MakeToggleBtn(MainPnl, 'Protection', 'Real-time blocking', 24, 418, 198, 6, ClrEmerald);
  FBtnPause.ToggledOn := True;
  FBtnMitm := MakeToggleBtn(MainPnl, 'MITM Proxy', 'All traffic TLS', 236, 418, 198, 7, ClrCyan);
  FBtnCloud := MakeToggleBtn(MainPnl, 'Cloud Wait', 'Hold for verdict', 448, 418, 200, 8, ClrEmerald);
  FBtnCloud.ToggledOn := True;

  // Subtle tip footer
  FooterLbl := TLabel.Create(Self);
  FooterLbl.Parent := MainPnl;
  FooterLbl.Left := 24;
  FooterLbl.Top := 486;
  FooterLbl.Width := 624;
  FooterLbl.Height := 48;
  FooterLbl.WordWrap := True;
  FooterLbl.AutoSize := False;
  FooterLbl.Caption :=
    'Drag suspicious files straight into Quarantine to isolate them. ' +
    'Critical Windows binaries are always protected from automatic removal.';
  FooterLbl.Font.Name := 'Segoe UI';
  FooterLbl.Font.Height := -11;
  FooterLbl.Font.Color := TxtDim;
  FooterLbl.ParentColor := False;
  FooterLbl.ParentFont := False;

  // Smooth 40ms animation loop (radar sweep + breathing halo + telemetry bars)
  FAnimTimer := TTimer.Create(Self);
  FAnimTimer.Interval := 40;
  FAnimTimer.OnTimer := @AnimTick;
  FAnimTimer.Enabled := True;
end;

destructor THubForm.Destroy;
begin
  if FAnimTimer <> nil then
    FAnimTimer.Enabled := False;
  inherited Destroy;
end;

procedure THubForm.SetStatus(const AService, AProtection, AMitm, ACloud: string);
var
  SLow, PLow, MLow, CLow: string;
  SvcOffline: Boolean;
  EffProt, EffMitm, EffCloud: string;
begin
  SLow := LowerCase(AService);
  SvcOffline := (Pos('stop', SLow) > 0) or (Pos('off', SLow) > 0) or (Pos('not ', SLow) > 0);

  if SvcOffline then
  begin
    EffProt := 'Offline';
    EffMitm := 'Offline';
    EffCloud := 'Offline';
  end
  else
  begin
    EffProt := AProtection;
    EffMitm := AMitm;
    EffCloud := ACloud;
  end;

  FServiceText := AService;
  FProtText := EffProt;
  FMitmText := EffMitm;
  FCloudText := EffCloud;

  if FServiceCard <> nil then
  begin
    FServiceCard.Value := AService;
    FServiceCard.DotColor := StatusColor(AService, True);
    FServiceCard.PillText := PillForStatus(AService);
  end;
  if FProtCard <> nil then
  begin
    FProtCard.Value := EffProt;
    FProtCard.DotColor := StatusColor(EffProt, True);
    FProtCard.PillText := PillForStatus(EffProt);
  end;
  if FMitmCard <> nil then
  begin
    FMitmCard.Value := EffMitm;
    FMitmCard.DotColor := StatusColor(EffMitm, False);
    FMitmCard.PillText := PillForStatus(EffMitm);
  end;
  if FCloudCard <> nil then
  begin
    FCloudCard.Value := EffCloud;
    FCloudCard.DotColor := StatusColor(EffCloud, True);
    FCloudCard.PillText := PillForStatus(EffCloud);
  end;

  PLow := LowerCase(EffProt);
  MLow := LowerCase(EffMitm);
  CLow := LowerCase(EffCloud);

  if FBtnPause <> nil then
    FBtnPause.ToggledOn := (not SvcOffline) and (Pos('pause', PLow) = 0);
  if FBtnMitm <> nil then
    FBtnMitm.ToggledOn := (not SvcOffline) and (Pos('enable', MLow) > 0);
  if FBtnCloud <> nil then
    FBtnCloud.ToggledOn := (not SvcOffline) and (Pos('enable', CLow) > 0);

  if SvcOffline then
    FHeroState := 3
  else if Pos('pause', PLow) > 0 then
    FHeroState := 2
  else if (Pos('run', SLow) > 0) or (Pos('active', PLow) > 0) then
    FHeroState := 1
  else
    FHeroState := 0;

  if FHeroBox <> nil then
    FHeroBox.Invalidate;
end;

procedure THubForm.Forward(Sender: TObject);
var
  id: Integer;
begin
  if Sender is TComponent then
    id := TComponent(Sender).Tag
  else
    id := 0;
  case id of
    1: if Assigned(OnOpenScanner) then OnOpenScanner(Self);
    2: if Assigned(OnOpenQuarantine) then OnOpenQuarantine(Self);
    3: if Assigned(OnOpenReputation) then OnOpenReputation(Self);
    4: if Assigned(OnCheckUpdates) then OnCheckUpdates(Self);
    5: if Assigned(OnOpenWebConsole) then OnOpenWebConsole(Self);
    6: if Assigned(OnTogglePause) then OnTogglePause(Self);
    7: if Assigned(OnToggleMitm) then OnToggleMitm(Self);
    8: if Assigned(OnToggleCloudWait) then OnToggleCloudWait(Self);
  end;
end;

end.
