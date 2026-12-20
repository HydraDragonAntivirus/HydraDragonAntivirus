unit UWidget;

{ ---------------------------------------------------------------------------
  UWidget / TWidgetForm - COMODO-style floating desktop VirusKov widget.

  Appears automatically at the top-right corner of the desktop work area
  without stealing focus or showing in the taskbar. Shows the authentic
  VIRUSKOV wordmark (white VIRUS + crimson #FF2438 KOV) with a live status
  dot, can be dragged anywhere, double-click opens the Dashboard, and
  right-click opens the tray menu.
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Windows, Classes, SysUtils, Forms, Controls, Graphics, Menus, ExtCtrls, LCLType, UTheme;

type
  TWidgetForm = class(TForm)
  private
    FPaintBox: TPaintBox;
    FStatusColor: TColor;
    FStatusHint: string;
    FDragging: Boolean;
    FDragStart: TPoint;
    FHover: Boolean;
    FOnOpenHub: TNotifyEvent;
    procedure ApplyRoundRegion;
    procedure BoxPaint(Sender: TObject);
    procedure BoxMouseDown(Sender: TObject; Button: TMouseButton;
      Shift: TShiftState; X, Y: Integer);
    procedure BoxMouseMove(Sender: TObject; Shift: TShiftState; X, Y: Integer);
    procedure BoxMouseUp(Sender: TObject; Button: TMouseButton;
      Shift: TShiftState; X, Y: Integer);
    procedure BoxDblClick(Sender: TObject);
    procedure BoxMouseEnter(Sender: TObject);
    procedure BoxMouseLeave(Sender: TObject);
  protected
    procedure CreateParams(var Params: TCreateParams); override;
    procedure CreateHandle; override;
  public
    constructor Create(AOwner: TComponent); override;
    procedure PositionTopRight;
    procedure ShowNoActivate;
    procedure SetProtectionStatus(AState: Integer; const AHint: string);
    property OnOpenHub: TNotifyEvent read FOnOpenHub write FOnOpenHub;
  end;

implementation

const
  WIDGET_W = 166;
  WIDGET_H = 44;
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
  DoubleBuffered := True;
  AlphaBlend := True;
  AlphaBlendValue := 236;
  FStatusColor := RGBToColor(14, 165, 233);
  FStatusHint := 'HydraDragon EDR - Checking...';
  Hint := FStatusHint;
  ShowHint := True;

  FPaintBox := TPaintBox.Create(Self);
  FPaintBox.Parent := Self;
  FPaintBox.Align := alClient;
  FPaintBox.Cursor := crHandPoint;
  FPaintBox.Hint := FStatusHint;
  FPaintBox.ShowHint := True;
  FPaintBox.OnPaint := @BoxPaint;
  FPaintBox.OnMouseDown := @BoxMouseDown;
  FPaintBox.OnMouseMove := @BoxMouseMove;
  FPaintBox.OnMouseUp := @BoxMouseUp;
  FPaintBox.OnDblClick := @BoxDblClick;
  FPaintBox.OnMouseEnter := @BoxMouseEnter;
  FPaintBox.OnMouseLeave := @BoxMouseLeave;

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
  // Show purely via Win32 SetWindowPos so LCL does not create a taskbar button.
  SetWindowPos(Handle, HWND_TOPMOST, Left, Top, Width, Height,
    SWP_NOACTIVATE or SWP_SHOWWINDOW or SWP_FRAMECHANGED);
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
  if FPaintBox <> nil then
  begin
    FPaintBox.Hint := AHint;
    FPaintBox.Invalidate;
  end;
end;

procedure TWidgetForm.BoxPaint(Sender: TObject);
var
  C: TCanvas;
  BorderClr: TColor;
begin
  C := FPaintBox.Canvas;
  C.Brush.Style := bsSolid;
  C.Brush.Color := VkHeader;
  C.FillRect(FPaintBox.ClientRect);

  if FHover then
    BorderClr := VkCrimson
  else
    BorderClr := RGBToColor(52, 26, 34);

  C.Pen.Color := BorderClr;
  C.Pen.Width := 1;
  C.RoundRect(0, 0, Width - 1, Height - 1, 14, 14);

  // Live glowing status dot on the left
  C.Brush.Color := RGBToColor(28, 32, 42);
  C.Pen.Color := FStatusColor;
  C.Ellipse(10, 14, 26, 30);
  C.Brush.Color := FStatusColor;
  C.Pen.Color := FStatusColor;
  C.Ellipse(14, 18, 22, 26);

  // Authentic VIRUSKOV wordmark (white VIRUS + crimson #FF2438 KOV)
  DrawVirusKovLogo(
    C,
    Classes.Rect(30, 1, Width - 6, Height - 1),
    VkHeader
  );
end;

procedure TWidgetForm.BoxMouseDown(Sender: TObject; Button: TMouseButton;
  Shift: TShiftState; X, Y: Integer);
var
  Pt: TPoint;
begin
  if Button = mbLeft then
  begin
    FDragging := True;
    FDragStart := Classes.Point(X, Y);
  end
  else if (Button = mbRight) and (PopupMenu <> nil) then
  begin
    Pt := FPaintBox.ClientToScreen(Classes.Point(X, Y));
    PopupMenu.PopUp(Pt.X, Pt.Y);
  end;
end;

procedure TWidgetForm.BoxMouseMove(Sender: TObject; Shift: TShiftState; X, Y: Integer);
begin
  if FDragging then
  begin
    Left := Left + (X - FDragStart.X);
    Top := Top + (Y - FDragStart.Y);
  end;
end;

procedure TWidgetForm.BoxMouseUp(Sender: TObject; Button: TMouseButton;
  Shift: TShiftState; X, Y: Integer);
begin
  if Button = mbLeft then
    FDragging := False;
end;

procedure TWidgetForm.BoxDblClick(Sender: TObject);
begin
  if Assigned(FOnOpenHub) then
    FOnOpenHub(Self);
end;

procedure TWidgetForm.BoxMouseEnter(Sender: TObject);
begin
  FHover := True;
  AlphaBlendValue := 255;
  FPaintBox.Invalidate;
end;

procedure TWidgetForm.BoxMouseLeave(Sender: TObject);
begin
  FHover := False;
  AlphaBlendValue := 236;
  FPaintBox.Invalidate;
end;

end.
