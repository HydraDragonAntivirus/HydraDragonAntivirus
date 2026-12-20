unit UHub;

{ ---------------------------------------------------------------------------
  UHub / THubForm - unified HydraDragon Antivirus dashboard window.

  Ultra-modern dark Windows 11-style security console built purely in LCL
  (no .lfm, no external packages). Uses DWM dark title bar when available,
  custom-painted rounded KPI cards, live protection shield hero banner,
  hover-aware sidebar navigation, and sleek pill action buttons.

  Public interface matches the original THubForm so Unit1 needs zero changes.
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Windows, Classes, SysUtils, Forms, Controls, Graphics, StdCtrls, ExtCtrls, UTheme;

type
  { TModernBtn - custom-painted rounded button with hover and active states }
  TModernBtn = class(TCustomControl)
  private
    FHover: Boolean;
    FDown: Boolean;
    FPrimary: Boolean;
    FSidebar: Boolean;
    FActive: Boolean;
    FGlyph: string;
    FSubText: string;
    FAccentColor: TColor;
    procedure SetAccentColor(AValue: TColor);
    procedure SetActive(AValue: Boolean);
  protected
    procedure Paint; override;
    procedure MouseEnter; override;
    procedure MouseLeave; override;
    procedure MouseDown(Button: TMouseButton; Shift: TShiftState; X, Y: Integer); override;
    procedure MouseUp(Button: TMouseButton; Shift: TShiftState; X, Y: Integer); override;
  public
    constructor Create(AOwner: TComponent); override;
    property Primary: Boolean read FPrimary write FPrimary;
    property Sidebar: Boolean read FSidebar write FSidebar;
    property Active: Boolean read FActive write SetActive;
    property Glyph: string read FGlyph write FGlyph;
    property SubText: string read FSubText write FSubText;
    property AccentColor: TColor read FAccentColor write SetAccentColor;
  end;

  { TStatusCard - custom-painted rounded KPI card with status dot & accent }
  TStatusCard = class(TCustomControl)
  private
    FTitle: string;
    FValue: string;
    FDotColor: TColor;
    FHintText: string;
    procedure SetValue(const AValue: string);
    procedure SetDotColor(AValue: TColor);
    procedure SetHintText(const AValue: string);
  protected
    procedure Paint; override;
  public
    constructor Create(AOwner: TComponent); override;
    property Title: string read FTitle write FTitle;
    property Value: string read FValue write SetValue;
    property DotColor: TColor read FDotColor write SetDotColor;
    property HintText: string read FHintText write SetHintText;
  end;

  { THubForm }
  THubForm = class(TForm)
  private
    FHeroBox: TPaintBox;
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
    procedure HeroPaint(Sender: TObject);
    procedure SidebarPaint(Sender: TObject);
    procedure EnableDarkTitleBar;
    function StatusColor(const AText: string; APositiveIsGreen: Boolean): TColor;
    function MakeNavBtn(AParent: TWinControl; const ACaption, AGlyph, ASub: string;
      ATop, ATag: Integer; AActive: Boolean = False): TModernBtn;
    function MakeActionBtn(AParent: TWinControl; const ACaption, AGlyph: string;
      ALeft, ATop, AWidth, ATag: Integer; AAccent: TColor; APrimary: Boolean = False): TModernBtn;
    function MakeCard(AParent: TWinControl; const ATitle, AInitial, AHint: string;
      ALeft, ATop, AWidth: Integer; ADotColor: TColor): TStatusCard;
  protected
    procedure CreateHandle; override;
  public
    OnOpenScanner: TNotifyEvent;
    OnOpenQuarantine: TNotifyEvent;
    OnOpenReputation: TNotifyEvent;
    OnCheckUpdates: TNotifyEvent;
    OnTogglePause: TNotifyEvent;
    OnToggleMitm: TNotifyEvent;
    OnToggleCloudWait: TNotifyEvent;
    OnOpenWebConsole: TNotifyEvent;
    constructor Create(AOwner: TComponent); override;
    procedure SetStatus(const AService, AProtection, AMitm, ACloud: string);
  end;

implementation

const
  DWMWA_USE_IMMERSIVE_DARK_MODE_20 = 20;
  DWMWA_USE_IMMERSIVE_DARK_MODE_19 = 19;

type
  TDwmSetWindowAttribute = function(hwnd: HWND; dwAttribute: DWORD;
    pvAttribute: Pointer; cbAttribute: DWORD): HRESULT; stdcall;

function BgColor: TColor; inline; begin Result := RGBToColor(11, 17, 27); end;
function SurfaceColor: TColor; inline; begin Result := RGBToColor(17, 25, 38); end;
function SidebarColor: TColor; inline; begin Result := RGBToColor(13, 20, 31); end;
function HoverColor: TColor; inline; begin Result := RGBToColor(26, 38, 56); end;
function DownColor: TColor; inline; begin Result := RGBToColor(15, 22, 34); end;
function BorderColor: TColor; inline; begin Result := RGBToColor(34, 48, 68); end;
function BorderHiColor: TColor; inline; begin Result := RGBToColor(56, 78, 108); end;
function TextPrimary: TColor; inline; begin Result := RGBToColor(241, 245, 249); end;
function TextSecondary: TColor; inline; begin Result := RGBToColor(148, 163, 184); end;
function TextMuted: TColor; inline; begin Result := RGBToColor(100, 116, 139); end;
function AccentCyan: TColor; inline; begin Result := RGBToColor(14, 165, 233); end;
function AccentGreen: TColor; inline; begin Result := RGBToColor(16, 185, 129); end;
function AccentAmber: TColor; inline; begin Result := RGBToColor(245, 158, 11); end;
function AccentRed: TColor; inline; begin Result := RGBToColor(239, 68, 68); end;

function BlendColor(C1, C2: TColor; Alpha: Single): TColor;
var
  R1, G1, B1, R2, G2, B2: Byte;
begin
  RedGreenBlue(ColorToRGB(C1), R1, G1, B1);
  RedGreenBlue(ColorToRGB(C2), R2, G2, B2);
  Result := RGBToColor(
    Round(R1 + (R2 - R1) * Alpha),
    Round(G1 + (G2 - G1) * Alpha),
    Round(B1 + (B2 - B1) * Alpha)
  );
end;

{ TModernBtn }

constructor TModernBtn.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  ControlStyle := ControlStyle + [csOpaque, csClickEvents, csDoubleClicks] - [csAcceptsControls];
  Cursor := crHandPoint;
  Width := 200;
  Height := 40;
  FAccentColor := AccentCyan;
  Font.Name := 'Segoe UI';
  Font.Height := -13;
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

procedure TModernBtn.Paint;
var
  R: TRect;
  FillClr, EdgeClr, CapClr: TColor;
  Tx, Ty, GlyW: Integer;
begin
  R := ClientRect;
  Canvas.Brush.Style := bsSolid;
  if FSidebar then
    Canvas.Brush.Color := SidebarColor
  else
    Canvas.Brush.Color := BgColor;
  Canvas.FillRect(R);

  if FPrimary then
  begin
    if FDown then
      FillClr := BlendColor(FAccentColor, clBlack, 0.25)
    else if FHover then
      FillClr := BlendColor(FAccentColor, clWhite, 0.12)
    else
      FillClr := FAccentColor;
    EdgeClr := FillClr;
    CapClr := clWhite;
  end
  else if FSidebar then
  begin
    if FDown then
      FillClr := DownColor
    else if FActive then
      FillClr := BlendColor(SidebarColor, FAccentColor, 0.16)
    else if FHover then
      FillClr := HoverColor
    else
      FillClr := SidebarColor;
    if FActive then
      EdgeClr := BlendColor(SidebarColor, FAccentColor, 0.35)
    else if FHover then
      EdgeClr := BorderColor
    else
      EdgeClr := SidebarColor;
    if FActive then
      CapClr := TextPrimary
    else if FHover then
      CapClr := TextPrimary
    else
      CapClr := TextSecondary;
  end
  else
  begin
    if FDown then
      FillClr := DownColor
    else if FHover then
      FillClr := HoverColor
    else
      FillClr := SurfaceColor;
    if FHover then
      EdgeClr := BlendColor(BorderColor, FAccentColor, 0.55)
    else
      EdgeClr := BorderColor;
    CapClr := TextPrimary;
  end;

  Canvas.Brush.Color := FillClr;
  Canvas.Pen.Color := EdgeClr;
  Canvas.Pen.Width := 1;
  Canvas.RoundRect(0, 0, Width - 1, Height - 1, 10, 10);

  // Active left indicator pill for sidebar buttons
  if FSidebar and FActive then
  begin
    Canvas.Brush.Color := FAccentColor;
    Canvas.Pen.Color := FAccentColor;
    Canvas.RoundRect(2, 10, 5, Height - 10, 3, 3);
  end;

  // Optional subtle accent bar for action buttons
  if (not FSidebar) and (not FPrimary) then
  begin
    Canvas.Brush.Color := FAccentColor;
    Canvas.Pen.Color := FAccentColor;
    Canvas.Ellipse(13, (Height - 8) div 2, 21, (Height + 8) div 2);
  end;

  Canvas.Brush.Style := bsClear;
  Canvas.Font.Name := 'Segoe UI';

  if FSidebar then
  begin
    Tx := 16;
    if FGlyph <> '' then
    begin
      Canvas.Font.Height := -14;
      Canvas.Font.Style := [];
      if FActive then
        Canvas.Font.Color := FAccentColor
      else if FHover then
        Canvas.Font.Color := TextPrimary
      else
        Canvas.Font.Color := TextMuted;
      GlyW := 24;
      Ty := (Height - Canvas.TextHeight(FGlyph)) div 2;
      Canvas.TextOut(Tx, Ty, FGlyph);
      Inc(Tx, GlyW);
    end;
    if FSubText <> '' then
    begin
      Canvas.Font.Height := -13;
      if FActive then Canvas.Font.Style := [fsBold] else Canvas.Font.Style := [];
      Canvas.Font.Color := CapClr;
      Canvas.TextOut(Tx, 6, Caption);
      Canvas.Font.Height := -10;
      Canvas.Font.Style := [];
      Canvas.Font.Color := TextMuted;
      Canvas.TextOut(Tx, 25, FSubText);
    end
    else
    begin
      Canvas.Font.Height := -13;
      if FActive then Canvas.Font.Style := [fsBold] else Canvas.Font.Style := [];
      Canvas.Font.Color := CapClr;
      Ty := (Height - Canvas.TextHeight(Caption)) div 2;
      Canvas.TextOut(Tx, Ty, Caption);
    end;
  end
  else
  begin
    Canvas.Font.Height := -12;
    Canvas.Font.Style := [fsBold];
    Canvas.Font.Color := CapClr;
    if FPrimary then
      Tx := (Width - Canvas.TextWidth(Caption)) div 2
    else
      Tx := 30;
    Ty := (Height - Canvas.TextHeight(Caption)) div 2;
    Canvas.TextOut(Tx, Ty, Caption);
  end;
end;

{ TStatusCard }

constructor TStatusCard.Create(AOwner: TComponent);
begin
  inherited Create(AOwner);
  ControlStyle := ControlStyle + [csOpaque] - [csAcceptsControls];
  Width := 250;
  Height := 86;
  FDotColor := AccentCyan;
end;

procedure TStatusCard.SetValue(const AValue: string);
begin
  if FValue = AValue then Exit;
  FValue := AValue;
  Invalidate;
end;

procedure TStatusCard.SetDotColor(AValue: TColor);
begin
  if FDotColor = AValue then Exit;
  FDotColor := AValue;
  Invalidate;
end;

procedure TStatusCard.SetHintText(const AValue: string);
begin
  if FHintText = AValue then Exit;
  FHintText := AValue;
  Invalidate;
end;

procedure TStatusCard.Paint;
var
  PillR: TRect;
  DotFill: TColor;
begin
  Canvas.Brush.Style := bsSolid;
  Canvas.Brush.Color := BgColor;
  Canvas.FillRect(ClientRect);

  // Rounded card surface with hairline border
  Canvas.Brush.Color := SurfaceColor;
  Canvas.Pen.Color := BorderColor;
  Canvas.Pen.Width := 1;
  Canvas.RoundRect(0, 0, Width - 1, Height - 1, 12, 12);

  // Top accent hairline
  Canvas.Brush.Color := BlendColor(SurfaceColor, FDotColor, 0.75);
  Canvas.Pen.Color := BlendColor(SurfaceColor, FDotColor, 0.75);
  Canvas.RoundRect(16, 1, Width - 16, 3, 2, 2);

  // Live glowing indicator dot badge
  PillR := Classes.Rect(Width - 36, 12, Width - 14, 34);
  DotFill := BlendColor(SurfaceColor, FDotColor, 0.22);
  Canvas.Brush.Color := DotFill;
  Canvas.Pen.Color := BlendColor(SurfaceColor, FDotColor, 0.45);
  Canvas.Ellipse(PillR);
  Canvas.Brush.Color := FDotColor;
  Canvas.Pen.Color := FDotColor;
  Canvas.Ellipse(Width - 29, 19, Width - 21, 27);

  // Title (uppercase micro label)
  Canvas.Brush.Style := bsClear;
  Canvas.Font.Name := 'Segoe UI';
  Canvas.Font.Height := -10;
  Canvas.Font.Style := [fsBold];
  Canvas.Font.Color := TextMuted;
  Canvas.TextOut(16, 15, UpperCase(FTitle));

  // Value
  Canvas.Font.Height := -17;
  Canvas.Font.Style := [fsBold];
  Canvas.Font.Color := TextPrimary;
  Canvas.TextOut(16, 36, FValue);

  // Sub-hint
  if FHintText <> '' then
  begin
    Canvas.Font.Height := -10;
    Canvas.Font.Style := [];
    Canvas.Font.Color := TextSecondary;
    Canvas.TextOut(16, 62, FHintText);
  end;
end;

{ THubForm }

procedure THubForm.EnableDarkTitleBar;
var
  Lib: HMODULE;
  Fn: TDwmSetWindowAttribute;
  DarkVal: BOOL;
begin
  if HandleAllocated then
  begin
    Lib := LoadLibrary('dwmapi.dll');
    if Lib <> 0 then
    try
      Pointer(Fn) := GetProcAddress(Lib, 'DwmSetWindowAttribute');
      if Assigned(Fn) then
      begin
        DarkVal := True;
        if Failed(Fn(Handle, DWMWA_USE_IMMERSIVE_DARK_MODE_20, @DarkVal, SizeOf(DarkVal))) then
          Fn(Handle, DWMWA_USE_IMMERSIVE_DARK_MODE_19, @DarkVal, SizeOf(DarkVal));
      end;
    finally
      FreeLibrary(Lib);
    end;
  end;
end;

procedure THubForm.CreateHandle;
begin
  inherited CreateHandle;
  EnableDarkTitleBar;
end;

function THubForm.StatusColor(const AText: string; APositiveIsGreen: Boolean): TColor;
var
  S: string;
begin
  S := LowerCase(AText);
  if (Pos('run', S) > 0) or (Pos('active', S) > 0) or (Pos('enable', S) > 0) or
     (Pos('protect', S) > 0) or (Pos('online', S) > 0) then
  begin
    if APositiveIsGreen then Result := AccentGreen else Result := AccentCyan;
  end
  else if (Pos('pause', S) > 0) or (Pos('wait', S) > 0) or (Pos('check', S) > 0) or
          (Pos('start', S) > 0) or (Pos('stopp', S) > 0) then
    Result := AccentAmber
  else if (Pos('off', S) > 0) or (Pos('error', S) > 0) or (Pos('not ', S) > 0) or
          (Pos('disable', S) > 0) then
    Result := TextMuted
  else
    Result := AccentCyan;
end;

procedure THubForm.SidebarPaint(Sender: TObject);
var
  PB: TPaintBox;
  Pts: array[0..3] of TPoint;
begin
  PB := TPaintBox(Sender);
  PB.Canvas.Brush.Style := bsSolid;
  PB.Canvas.Brush.Color := SidebarColor;
  PB.Canvas.FillRect(PB.ClientRect);

  // Brand mark (geometric shield)
  PB.Canvas.Brush.Color := BlendColor(SidebarColor, AccentCyan, 0.22);
  PB.Canvas.Pen.Color := AccentCyan;
  PB.Canvas.Pen.Width := 2;
  PB.Canvas.RoundRect(18, 20, 50, 52, 10, 10);

  // Inner dragon/shield diamond
  PB.Canvas.Brush.Color := AccentCyan;
  PB.Canvas.Pen.Color := AccentCyan;
  Pts[0] := Point(34, 27);
  Pts[1] := Point(42, 34);
  Pts[2] := Point(34, 45);
  Pts[3] := Point(26, 34);
  PB.Canvas.Polygon(Pts);

  PB.Canvas.Brush.Style := bsClear;
  PB.Canvas.Font.Name := 'Segoe UI';
  PB.Canvas.Font.Height := -15;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := TextPrimary;
  PB.Canvas.TextOut(60, 19, 'HydraDragon');

  PB.Canvas.Font.Height := -10;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := AccentCyan;
  PB.Canvas.TextOut(60, 39, 'EDR SECURITY');

  // Section divider
  PB.Canvas.Font.Height := -9;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := TextMuted;
  PB.Canvas.TextOut(20, 76, 'PROTECTION TOOLS');

  // Right border hairline
  PB.Canvas.Pen.Width := 1;
  PB.Canvas.Pen.Color := BorderColor;
  PB.Canvas.MoveTo(PB.Width - 1, 0);
  PB.Canvas.LineTo(PB.Width - 1, PB.Height);

  // Bottom footer pill
  PB.Canvas.Brush.Style := bsSolid;
  PB.Canvas.Brush.Color := SurfaceColor;
  PB.Canvas.Pen.Color := BorderColor;
  PB.Canvas.RoundRect(16, PB.Height - 62, PB.Width - 16, PB.Height - 16, 10, 10);
  PB.Canvas.Brush.Color := AccentGreen;
  PB.Canvas.Pen.Color := AccentGreen;
  PB.Canvas.Ellipse(28, PB.Height - 44, 36, PB.Height - 36);
  PB.Canvas.Brush.Style := bsClear;
  PB.Canvas.Font.Height := -10;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := TextPrimary;
  PB.Canvas.TextOut(44, PB.Height - 50, 'Kernel Self-Protect');
  PB.Canvas.Font.Height := -9;
  PB.Canvas.Font.Style := [];
  PB.Canvas.Font.Color := TextMuted;
  PB.Canvas.TextOut(44, PB.Height - 34, 'OwlyShield EDR Engine');
end;

procedure THubForm.HeroPaint(Sender: TObject);
var
  PB: TPaintBox;
  RingClr: TColor;
  HeadText, SubText, PillText: string;
  PillW: Integer;
  ShieldPts: array[0..5] of TPoint;
begin
  PB := TPaintBox(Sender);
  PB.Canvas.Brush.Style := bsSolid;
  PB.Canvas.Brush.Color := BgColor;
  PB.Canvas.FillRect(PB.ClientRect);

  case FHeroState of
    1: begin
      RingClr := AccentGreen;
      HeadText := 'Your device is protected';
      SubText := 'Real-time kernel telemetry, cloud reputation, and ransomware guard are online.';
      PillText := 'PROTECTED';
    end;
    2: begin
      RingClr := AccentAmber;
      HeadText := 'Protection is paused';
      SubText := 'Real-time blocking is temporarily suspended. Resume protection when ready.';
      PillText := 'PAUSED';
    end;
    3: begin
      RingClr := AccentRed;
      HeadText := 'EDR service offline';
      SubText := 'Background protection service is not running. Start the service from the tray menu.';
      PillText := 'ATTENTION';
    end;
  else
    RingClr := AccentCyan;
    HeadText := 'Checking protection status...';
    SubText := 'Connecting to the HydraDragon EDR service and security modules.';
    PillText := 'CHECKING';
  end;

  // Hero card container
  PB.Canvas.Brush.Color := BlendColor(SurfaceColor, RingClr, 0.08);
  PB.Canvas.Pen.Color := BlendColor(BorderColor, RingClr, 0.45);
  PB.Canvas.Pen.Width := 1;
  PB.Canvas.RoundRect(0, 0, PB.Width - 1, PB.Height - 1, 16, 16);

  // Subtle top glow bar
  PB.Canvas.Brush.Color := RingClr;
  PB.Canvas.Pen.Color := RingClr;
  PB.Canvas.RoundRect(24, 1, 140, 4, 2, 2);

  // Outer halo circle
  PB.Canvas.Brush.Color := BlendColor(SurfaceColor, RingClr, 0.18);
  PB.Canvas.Pen.Color := BlendColor(SurfaceColor, RingClr, 0.55);
  PB.Canvas.Pen.Width := 2;
  PB.Canvas.Ellipse(24, 24, 96, 96);

  // Inner solid shield badge
  PB.Canvas.Brush.Color := RingClr;
  PB.Canvas.Pen.Color := RingClr;
  ShieldPts[0] := Point(60, 40);
  ShieldPts[1] := Point(76, 47);
  ShieldPts[2] := Point(74, 67);
  ShieldPts[3] := Point(60, 80);
  ShieldPts[4] := Point(46, 67);
  ShieldPts[5] := Point(44, 47);
  PB.Canvas.Polygon(ShieldPts);

  // White check / pause / alert glyph inside shield
  PB.Canvas.Pen.Color := clWhite;
  PB.Canvas.Pen.Width := 3;
  if FHeroState = 1 then
  begin
    PB.Canvas.MoveTo(52, 60);
    PB.Canvas.LineTo(58, 66);
    PB.Canvas.LineTo(69, 53);
  end
  else if FHeroState = 2 then
  begin
    PB.Canvas.MoveTo(56, 52);
    PB.Canvas.LineTo(56, 68);
    PB.Canvas.MoveTo(64, 52);
    PB.Canvas.LineTo(64, 68);
  end
  else
  begin
    PB.Canvas.MoveTo(60, 50);
    PB.Canvas.LineTo(60, 62);
    PB.Canvas.MoveTo(60, 67);
    PB.Canvas.LineTo(60, 69);
  end;

  // Status pill badge
  PB.Canvas.Brush.Style := bsSolid;
  PB.Canvas.Font.Name := 'Segoe UI';
  PB.Canvas.Font.Height := -9;
  PB.Canvas.Font.Style := [fsBold];
  PillW := PB.Canvas.TextWidth(PillText) + 20;
  PB.Canvas.Brush.Color := BlendColor(SurfaceColor, RingClr, 0.25);
  PB.Canvas.Pen.Color := BlendColor(SurfaceColor, RingClr, 0.65);
  PB.Canvas.Pen.Width := 1;
  PB.Canvas.RoundRect(118, 22, 118 + PillW, 42, 10, 10);
  PB.Canvas.Brush.Style := bsClear;
  PB.Canvas.Font.Color := BlendColor(RingClr, clWhite, 0.35);
  PB.Canvas.TextOut(128, 26, PillText);

  // Authentic VIRUSKOV logo at top-right (COMODO-style brand stamp)
  DrawVirusKovLogo(
    PB.Canvas,
    Classes.Rect(PB.Width - 144, 14, PB.Width - 18, 56),
    BlendColor(SurfaceColor, RingClr, 0.08)
  );

  // Headline
  PB.Canvas.Font.Height := -22;
  PB.Canvas.Font.Style := [fsBold];
  PB.Canvas.Font.Color := TextPrimary;
  PB.Canvas.TextOut(118, 48, HeadText);

  // Subtitle
  PB.Canvas.Font.Height := -12;
  PB.Canvas.Font.Style := [];
  PB.Canvas.Font.Color := TextSecondary;
  PB.Canvas.TextOut(118, 80, SubText);
end;

function THubForm.MakeNavBtn(AParent: TWinControl; const ACaption, AGlyph, ASub: string;
  ATop, ATag: Integer; AActive: Boolean): TModernBtn;
begin
  Result := TModernBtn.Create(Self);
  Result.Parent := AParent;
  Result.Left := 14;
  Result.Top := ATop;
  Result.Width := 212;
  Result.Height := 48;
  Result.Caption := ACaption;
  Result.Glyph := AGlyph;
  Result.SubText := ASub;
  Result.Sidebar := True;
  Result.Active := AActive;
  Result.AccentColor := AccentCyan;
  Result.Tag := ATag;
  Result.OnClick := @Forward;
end;

function THubForm.MakeActionBtn(AParent: TWinControl; const ACaption, AGlyph: string;
  ALeft, ATop, AWidth, ATag: Integer; AAccent: TColor; APrimary: Boolean): TModernBtn;
begin
  Result := TModernBtn.Create(Self);
  Result.Parent := AParent;
  Result.Left := ALeft;
  Result.Top := ATop;
  Result.Width := AWidth;
  Result.Height := 38;
  Result.Caption := ACaption;
  Result.Glyph := AGlyph;
  Result.Primary := APrimary;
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
  Result.Height := 86;
  Result.Title := ATitle;
  Result.Value := AInitial;
  Result.HintText := AHint;
  Result.DotColor := ADotColor;
end;

constructor THubForm.Create(AOwner: TComponent);
var
  SidePnl, MainPnl: TPanel;
  SidePaint: TPaintBox;
  SecLbl, FooterLbl: TLabel;
begin
  inherited CreateNew(AOwner);
  Caption := 'HydraDragon Antivirus';
  Width := 880;
  Height := 560;
  Position := poScreenCenter;
  Constraints.MinWidth := 820;
  Constraints.MinHeight := 520;
  Color := BgColor;
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  Font.Color := TextPrimary;
  ShowInTaskBar := stAlways;
  BorderStyle := bsSingle;
  DoubleBuffered := True;

  FServiceText := 'Checking...';
  FProtText := 'Active';
  FMitmText := 'Disabled';
  FCloudText := 'Enabled';
  FHeroState := 0;

  // Left navigation sidebar
  SidePnl := TPanel.Create(Self);
  SidePnl.Parent := Self;
  SidePnl.Align := alLeft;
  SidePnl.Width := 240;
  SidePnl.BevelOuter := bvNone;
  SidePnl.Color := SidebarColor;
  SidePnl.ParentColor := False;
  SidePnl.DoubleBuffered := True;

  SidePaint := TPaintBox.Create(Self);
  SidePaint.Parent := SidePnl;
  SidePaint.Align := alClient;
  SidePaint.OnPaint := @SidebarPaint;

  FBtnScan := MakeNavBtn(SidePnl, 'Scanner', '>', 'On-demand file & registry scan', 98, 1, True);
  FBtnQuar := MakeNavBtn(SidePnl, 'Quarantine', '#', 'Isolated samples & exclusions', 152, 2);
  FBtnRep := MakeNavBtn(SidePnl, 'File Reputation', '*', 'Bulk cloud & local verdict lookup', 206, 3);
  FBtnUpdates := MakeNavBtn(SidePnl, 'Check Updates', '^', 'Keep engine & signatures current', 260, 4);
  FBtnWeb := MakeNavBtn(SidePnl, 'Web Console', '@', 'Open dashboard in browser', 314, 5);

  // Main workspace area
  MainPnl := TPanel.Create(Self);
  MainPnl.Parent := Self;
  MainPnl.Align := alClient;
  MainPnl.BevelOuter := bvNone;
  MainPnl.Color := BgColor;
  MainPnl.ParentColor := False;
  MainPnl.DoubleBuffered := True;

  // Hero status banner
  FHeroBox := TPaintBox.Create(Self);
  FHeroBox.Parent := MainPnl;
  FHeroBox.Left := 24;
  FHeroBox.Top := 24;
  FHeroBox.Width := 590;
  FHeroBox.Height := 120;
  FHeroBox.OnPaint := @HeroPaint;

  // Status KPI grid (2x2)
  FServiceCard := MakeCard(MainPnl, 'EDR Service', FServiceText, 'Background agent daemon', 24, 162, 286, AccentCyan);
  FProtCard := MakeCard(MainPnl, 'Real-Time Protection', FProtText, 'Behavioral & file shield', 328, 162, 286, AccentGreen);
  FMitmCard := MakeCard(MainPnl, 'MITM All Traffic', FMitmText, 'TLS inspection proxy', 24, 262, 286, TextMuted);
  FCloudCard := MakeCard(MainPnl, 'Cloud Wait Mode', FCloudText, 'Hold briefly for cloud verdict', 328, 262, 286, AccentCyan);

  // Quick actions header
  SecLbl := TLabel.Create(Self);
  SecLbl.Parent := MainPnl;
  SecLbl.Left := 24;
  SecLbl.Top := 366;
  SecLbl.Caption := 'QUICK CONTROLS';
  SecLbl.Font.Name := 'Segoe UI';
  SecLbl.Font.Height := -9;
  SecLbl.Font.Style := [fsBold];
  SecLbl.Font.Color := TextMuted;
  SecLbl.ParentColor := False;
  SecLbl.ParentFont := False;

  FBtnPause := MakeActionBtn(MainPnl, 'Pause / Resume Protection', '', 24, 386, 200, 6, AccentAmber);
  FBtnMitm := MakeActionBtn(MainPnl, 'Toggle MITM Proxy', '', 234, 386, 178, 7, AccentCyan);
  FBtnCloud := MakeActionBtn(MainPnl, 'Toggle Cloud Wait', '', 422, 386, 192, 8, AccentGreen);

  // Subtle info bar at bottom
  FooterLbl := TLabel.Create(Self);
  FooterLbl.Parent := MainPnl;
  FooterLbl.Left := 24;
  FooterLbl.Top := 446;
  FooterLbl.Width := 590;
  FooterLbl.Height := 58;
  FooterLbl.WordWrap := True;
  FooterLbl.AutoSize := False;
  FooterLbl.Caption :=
    'Tip: Drag files into the Quarantine window to isolate them manually. ' +
    'Critical Windows system files are protected and never quarantined automatically.' + LineEnding +
    'Kernel self-protection is actively enforced by the HydraDragon EDR driver.';
  FooterLbl.Font.Name := 'Segoe UI';
  FooterLbl.Font.Height := -11;
  FooterLbl.Font.Color := TextMuted;
  FooterLbl.ParentColor := False;
  FooterLbl.ParentFont := False;
end;

procedure THubForm.SetStatus(const AService, AProtection, AMitm, ACloud: string);
var
  SLow, PLow: string;
begin
  FServiceText := AService;
  FProtText := AProtection;
  FMitmText := AMitm;
  FCloudText := ACloud;

  if FServiceCard <> nil then
  begin
    FServiceCard.Value := AService;
    FServiceCard.DotColor := StatusColor(AService, True);
  end;
  if FProtCard <> nil then
  begin
    FProtCard.Value := AProtection;
    FProtCard.DotColor := StatusColor(AProtection, True);
  end;
  if FMitmCard <> nil then
  begin
    FMitmCard.Value := AMitm;
    FMitmCard.DotColor := StatusColor(AMitm, False);
  end;
  if FCloudCard <> nil then
  begin
    FCloudCard.Value := ACloud;
    FCloudCard.DotColor := StatusColor(ACloud, True);
  end;

  SLow := LowerCase(AService);
  PLow := LowerCase(AProtection);
  if (Pos('pause', PLow) > 0) then
    FHeroState := 2
  else if (Pos('stop', SLow) > 0) or (Pos('off', SLow) > 0) or (Pos('not ', SLow) > 0) then
    FHeroState := 3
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
