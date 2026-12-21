unit UWidget;

{ ---------------------------------------------------------------------------
  UWidget / TWidgetForm - COMODO-style floating desktop VirusKov widget.

  Appears automatically at the top-right corner of the desktop work area
  without stealing focus or showing in the taskbar. Paints directly via
  WM_PAINT (with an offscreen TBitmap buffer) so the VIRUSKOV wordmark and
  live status dot ALWAYS render even when shown purely via Win32
  SetWindowPos(SWP_NOACTIVATE or SWP_SHOWWINDOW).
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Windows, Classes, SysUtils, Forms, Controls, Graphics, Menus, LCLType,
  LMessages, UTheme;

type
  TWidgetForm = class(TForm)
  private
    FStatusColor: TColor;
    FStatusHint: string;
    FDragging: Boolean;
    FDragStart: TPoint;
    FHover: Boolean;
    FOnOpenHub: TNotifyEvent;
    procedure ApplyRoundRegion;
    procedure RenderTo(ACanvas: TCanvas);
    procedure WMPaint(var Msg: TLMPaint); message WM_PAINT;
    procedure WMEraseBkgnd(var Msg: TLMEraseBkgnd); message WM_ERASEBKGND;
  protected
    procedure CreateParams(var Params: TCreateParams); override;
    procedure CreateHandle; override;
    procedure MouseDown(Button: TMouseButton; Shift: TShiftState; X, Y: Integer); override;
    procedure MouseMove(Shift: TShiftState; X, Y: Integer); override;
    procedure MouseUp(Button: TMouseButton; Shift: TShiftState; X, Y: Integer); override;
    procedure DblClick; override;
    procedure MouseEnter; override;
    procedure MouseLeave; override;
  public
    constructor Create(AOwner: TComponent); override;
    procedure PositionTopRight;
    procedure ShowNoActivate;
    procedure SetProtectionStatus(AState: Integer; const AHint: string);
    property OnOpenHub: TNotifyEvent read FOnOpenHub write FOnOpenHub;
  end;

implementation

const
  WIDGET_W = 184;
  WIDGET_H = 46;
  WIDGET_MARGIN = 16;

{ TWidgetForm }

constructor TWidgetForm.Create(AOwner: TComponent);
begin
  inherited CreateNew(AOwner);
  BorderStyle := bsNone;
  FormStyle := fsStayOnTop;
  ShowInTaskBar := stNever;
  Width := WIDGET_W;
  Height := WIDGET_H;
  ClientWidth := WIDGET_W;
  ClientHeight := WIDGET_H;
  Color := VkHeader;
  DoubleBuffered := False;
  AlphaBlend := True;
  AlphaBlendValue := 242;
  Cursor := crHandPoint;
  FStatusColor := RGBToColor(14, 165, 233);
  FStatusHint := 'HydraDragon EDR - Checking...';
  Hint := FStatusHint;
  ShowHint := True;
  PositionTopRight;
end;

procedure TWidgetForm.CreateParams(var Params: TCreateParams);
begin
  inherited CreateParams(Params);
  Params.Style := (Params.Style and (not WS_OVERLAPPEDWINDOW)) or WS_POPUP;
  Params.ExStyle := (Params.ExStyle or WS_EX_TOOLWINDOW or WS_EX_TOPMOST or WS_EX_NOACTIVATE)
    and (not WS_EX_APPWINDOW);
  if Application <> nil then
    Params.WndParent := Application.Handle;
end;

procedure TWidgetForm.CreateHandle;
var
  ExStyle: LONG_PTR;
begin
  inherited CreateHandle;
  // Force Win32 shell to never display a taskbar button for the floating widget.
  ExStyle := GetWindowLongPtr(Handle, GWL_EXSTYLE);
  ExStyle := (ExStyle or WS_EX_TOOLWINDOW or WS_EX_TOPMOST or WS_EX_NOACTIVATE)
    and (not WS_EX_APPWINDOW);
  SetWindowLongPtr(Handle, GWL_EXSTYLE, ExStyle);
  ApplyRoundRegion;
end;

procedure TWidgetForm.ApplyRoundRegion;
var
  Rgn: HRGN;
begin
  if not HandleAllocated then Exit;
  Rgn := CreateRoundRectRgn(0, 0, Width + 1, Height + 1, 14, 14);
  SetWindowRgn(Handle, Rgn, True);
end;

procedure TWidgetForm.PositionTopRight;
var
  WA: TRect;
begin
  WA := Screen.WorkAreaRect;
  Left := WA.Right - Width - WIDGET_MARGIN;
  Top := WA.Top + WIDGET_MARGIN;
end;

procedure TWidgetForm.ShowNoActivate;
begin
  if not HandleAllocated then
    HandleNeeded;
  ApplyRoundRegion;
  PositionTopRight;
  SetWindowPos(Handle, HWND_TOPMOST, Left, Top, Width, Height,
    SWP_NOACTIVATE or SWP_SHOWWINDOW or SWP_FRAMECHANGED);
  InvalidateRect(Handle, nil, False);
  UpdateWindow(Handle);
end;

procedure TWidgetForm.SetProtectionStatus(AState: Integer; const AHint: string);
begin
  case AState of
    1: FStatusColor := RGBToColor(16, 185, 129); // protected (emerald)
    2: FStatusColor := RGBToColor(245, 158, 11); // paused (amber)
    3: FStatusColor := RGBToColor(239, 68, 68);  // offline (red)
  else
    FStatusColor := RGBToColor(14, 165, 233);    // checking (cyan)
  end;
  FStatusHint := AHint;
  Hint := AHint;
  if HandleAllocated then
    InvalidateRect(Handle, nil, False);
end;

procedure TWidgetForm.RenderTo(ACanvas: TCanvas);
var
  BorderClr: TColor;
begin
  ACanvas.Brush.Style := bsSolid;
  ACanvas.Brush.Color := VkHeader;
  ACanvas.FillRect(Classes.Rect(0, 0, Width, Height));

  if FHover then
    BorderClr := VkCrimson
  else
    BorderClr := RGBToColor(52, 26, 34);

  ACanvas.Pen.Color := BorderClr;
  ACanvas.Pen.Width := 1;
  ACanvas.RoundRect(0, 0, Width - 1, Height - 1, 14, 14);

  // Live glowing status dot on the left
  ACanvas.Brush.Color := RGBToColor(24, 30, 42);
  ACanvas.Pen.Color := FStatusColor;
  ACanvas.Ellipse(10, 15, 26, 31);
  ACanvas.Brush.Color := FStatusColor;
  ACanvas.Pen.Color := FStatusColor;
  ACanvas.Ellipse(14, 19, 22, 27);

  // Authentic VIRUSKOV wordmark (white VIRUS + crimson #FF2438 KOV)
  DrawVirusKovLogo(
    ACanvas,
    Classes.Rect(30, 2, Width - 6, Height - 2),
    VkHeader
  );
end;

procedure TWidgetForm.WMEraseBkgnd(var Msg: TLMEraseBkgnd);
begin
  Msg.Result := 1;
end;

procedure TWidgetForm.WMPaint(var Msg: TLMPaint);
var
  PS: Windows.PAINTSTRUCT;
  DC: HDC;
  Buf: TBitmap;
begin
  if Msg.DC <> 0 then
  begin
    Buf := TBitmap.Create;
    try
      Buf.SetSize(Width, Height);
      RenderTo(Buf.Canvas);
      BitBlt(Msg.DC, 0, 0, Width, Height, Buf.Canvas.Handle, 0, 0, SRCCOPY);
    finally
      Buf.Free;
    end;
  end
  else
  begin
    DC := BeginPaint(Handle, PS);
    try
      Buf := TBitmap.Create;
      try
        Buf.SetSize(Width, Height);
        RenderTo(Buf.Canvas);
        BitBlt(DC, 0, 0, Width, Height, Buf.Canvas.Handle, 0, 0, SRCCOPY);
      finally
        Buf.Free;
      end;
    finally
      EndPaint(Handle, PS);
    end;
  end;
  Msg.Result := 0;
end;

procedure TWidgetForm.MouseDown(Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
var
  Pt: TPoint;
begin
  inherited MouseDown(Button, Shift, X, Y);
  if Button = mbLeft then
  begin
    FDragging := True;
    FDragStart := Classes.Point(X, Y);
  end
  else if (Button = mbRight) and (PopupMenu <> nil) then
  begin
    Pt := ClientToScreen(Classes.Point(X, Y));
    PopupMenu.PopUp(Pt.X, Pt.Y);
  end;
end;

procedure TWidgetForm.MouseMove(Shift: TShiftState; X, Y: Integer);
begin
  inherited MouseMove(Shift, X, Y);
  if FDragging then
  begin
    Left := Left + (X - FDragStart.X);
    Top := Top + (Y - FDragStart.Y);
  end;
end;

procedure TWidgetForm.MouseUp(Button: TMouseButton; Shift: TShiftState; X, Y: Integer);
begin
  inherited MouseUp(Button, Shift, X, Y);
  if Button = mbLeft then
    FDragging := False;
end;

procedure TWidgetForm.DblClick;
begin
  inherited DblClick;
  if Assigned(FOnOpenHub) then
    FOnOpenHub(Self);
end;

procedure TWidgetForm.MouseEnter;
begin
  inherited MouseEnter;
  FHover := True;
  AlphaBlendValue := 255;
  if HandleAllocated then
    InvalidateRect(Handle, nil, False);
end;

procedure TWidgetForm.MouseLeave;
begin
  inherited MouseLeave;
  FHover := False;
  AlphaBlendValue := 242;
  if HandleAllocated then
    InvalidateRect(Handle, nil, False);
end;

end.
