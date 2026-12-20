unit UTheme;

{ ---------------------------------------------------------------------------
  UTheme - Shared HydraDragon / VirusKov dark obsidian theme and logo renderer.

  Renders the authentic VIRUSKOV vector wordmark (from viruskov-wordmark.svg:
  titanium white "VIRUS" + crimson #FF2438 "KOV" with the signature sliced K
  and razor highlight) natively on any header panel, COMODO-style top-right.
  Also applies Windows 11 DWM dark title bars and consistent dark surfaces
  across all secondary forms (Quarantine, Scanner, File Reputation).
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Windows, Classes, SysUtils, Forms, Controls, Graphics, StdCtrls, ExtCtrls,
  ComCtrls, LCLIntf;

function VkBg: TColor; inline;
function VkHeader: TColor; inline;
function VkSurface: TColor; inline;
function VkBorder: TColor; inline;
function VkCrimson: TColor; inline;
function VkCrimsonDark: TColor; inline;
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

type
  TDwmSetWindowAttribute = function(hwnd: HWND; dwAttribute: DWORD;
    pvAttribute: Pointer; cbAttribute: DWORD): HRESULT; stdcall;

  TLogoHelper = class
    class procedure PaintLogo(Sender: TObject);
    class procedure ClickLogo(Sender: TObject);
  end;

function VkBg: TColor; inline; begin Result := RGBToColor(11, 14, 20); end;
function VkHeader: TColor; inline; begin Result := RGBToColor(8, 9, 12); end;
function VkSurface: TColor; inline; begin Result := RGBToColor(17, 22, 31); end;
function VkBorder: TColor; inline; begin Result := RGBToColor(34, 42, 56); end;
function VkCrimson: TColor; inline; begin Result := RGBToColor(255, 36, 56); end;
function VkCrimsonDark: TColor; inline; begin Result := RGBToColor(158, 11, 28); end;
function VkText: TColor; inline; begin Result := RGBToColor(241, 245, 249); end;
function VkTextSec: TColor; inline; begin Result := RGBToColor(148, 163, 184); end;
function VkTextMuted: TColor; inline; begin Result := RGBToColor(100, 116, 139); end;

procedure EnableDarkTitleBar(AForm: TCustomForm);
var
  Lib: HMODULE;
  Fn: TDwmSetWindowAttribute;
  DarkVal: BOOL;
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

  // Measure crisp bold geometric text
  ACanvas.Brush.Style := bsClear;
  ACanvas.Font.Name := 'Segoe UI';
  ACanvas.Font.Height := -16;
  ACanvas.Font.Style := [fsBold];

  VirusW := ACanvas.TextWidth('VIRUS');
  KovW := ACanvas.TextWidth('KOV');
  TotalW := VirusW + KovW;
  X0 := ARect.Left + (W - TotalW) div 2;
  Y0 := ARect.Top + (H - ACanvas.TextHeight('VIRUSKOV')) div 2;

  // "VIRUS" in crisp titanium white
  ACanvas.Font.Color := RGBToColor(248, 250, 252);
  ACanvas.TextOut(X0, Y0, 'VIRUS');

  // "KOV" in signature cyber crimson (#FF2438)
  Kx := X0 + VirusW;
  ACanvas.Font.Color := VkCrimson;
  ACanvas.TextOut(Kx, Y0, 'KOV');

  // Signature razor blade slash highlight on the 'K' (from viruskov-wordmark.svg)
  Tx := Kx + 2;
  Ty := Y0 + ACanvas.TextHeight('KOV') - 3;
  SlashY1 := Y0 + 5;
  SlashY2 := Ty;
  ACanvas.Pen.Color := RGBToColor(255, 255, 255);
  ACanvas.Pen.Width := 1;
  ACanvas.MoveTo(Tx + 1, SlashY2 - 2);
  ACanvas.LineTo(Tx + 6, SlashY1 + 5);

  // Crisp crimson underline accent bar
  ACanvas.Brush.Style := bsSolid;
  ACanvas.Brush.Color := VkCrimson;
  ACanvas.Pen.Color := VkCrimson;
  ACanvas.RoundRect(Kx, ARect.Bottom - 10, Kx + KovW, ARect.Bottom - 8, 1, 1);

  // Avoid unused warning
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

function AttachVirusKovLogo(AHeader: TPanel; ATopOffset: Integer): TPaintBox;
var
  LogoW, LogoH: Integer;
begin
  Result := nil;
  if AHeader = nil then Exit;

  LogoW := 124;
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
end;

procedure StyleControlsRecursive(AParent: TWinControl; AHeader, AAccent: TPanel);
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
    if C = AAccent then
    begin
      AAccent.Color := VkCrimson;
      AAccent.ParentColor := False;
      Continue;
    end;
    if C = AHeader then
    begin
      AHeader.Color := VkHeader;
      AHeader.ParentColor := False;
      AHeader.ParentBackground := False;
      StyleControlsRecursive(AHeader, AHeader, AAccent);
      Continue;
    end;

    if C is TPanel then
    begin
      P := TPanel(C);
      if AParent = AHeader then
        P.Color := VkHeader
      else
        P.Color := VkSurface;
      P.ParentColor := False;
      P.ParentBackground := False;
      P.BevelOuter := bvNone;
      StyleControlsRecursive(P, AHeader, AAccent);
    end
    else if C is TLabel then
    begin
      L := TLabel(C);
      L.ParentColor := False;
      L.ParentFont := False;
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
      LV.Color := RGBToColor(13, 17, 24);
      LV.Font.Color := VkText;
      LV.ParentFont := False;
      LV.ParentColor := False;
    end
    else if C is TEdit then
    begin
      E := TEdit(C);
      E.Color := RGBToColor(11, 14, 20);
      E.Font.Color := VkText;
      E.ParentFont := False;
      E.ParentColor := False;
    end
    else if C is TRadioButton then
    begin
      TRadioButton(C).Color := VkSurface;
      TRadioButton(C).ParentColor := False;
      TRadioButton(C).Font.Color := VkText;
      TRadioButton(C).ParentFont := False;
    end
    else if C is TCheckBox then
    begin
      TCheckBox(C).Color := VkSurface;
      TCheckBox(C).ParentColor := False;
      TCheckBox(C).Font.Color := VkText;
      TCheckBox(C).ParentFont := False;
    end;

    if (C is TWinControl) and not (C is TPanel) then
      StyleControlsRecursive(TWinControl(C), AHeader, AAccent);
  end;
end;

procedure ApplyDarkTheme(AForm: TCustomForm; AHeader: TPanel; AAccent: TPanel);
begin
  if AForm = nil then Exit;
  AForm.Color := VkBg;
  AForm.DoubleBuffered := True;
  EnableDarkTitleBar(AForm);
  StyleControlsRecursive(AForm, AHeader, AAccent);
end;

end.
