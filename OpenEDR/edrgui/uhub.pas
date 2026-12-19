unit UHub;

{ ---------------------------------------------------------------------------
  UHub / THubForm - unified HydraDragon Antivirus dashboard window.

  Single main window that brings the existing tools together instead of
  hiding them behind the tray menu: live protection/engine status cards,
  quick actions for Pause / MITM / Cloud Wait, and navigation buttons that
  open the Scanner, Quarantine, File Reputation and update check. The actual
  work stays in the existing forms; the hub only forwards clicks through
  callbacks the tray form assigns, so the units stay decoupled.

  The layout is built in code (no .lfm) to keep the form self-contained.
  --------------------------------------------------------------------------- }

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, Forms, Controls, Graphics, StdCtrls, ExtCtrls, Windows;

type
  THubForm = class(TForm)
  private
    StatusLbl: TLabel;
    ProtectionLbl: TLabel;
    MitmLbl: TLabel;
    CloudLbl: TLabel;
    InfoLbl: TLabel;
    BtnScan: TButton;
    BtnQuar: TButton;
    BtnRep: TButton;
    BtnUpdates: TButton;
    BtnPause: TButton;
    BtnMitm: TButton;
    BtnCloud: TButton;
    BtnWeb: TButton;
    procedure Forward(Sender: TObject);
    function MakeCard(AParent: TWinControl; const ATitle, AInitial: string;
      ALeft, ATop: Integer; out AValueLbl: TLabel): TPanel;
    function MakeNavButton(AParent: TWinControl; const ACaption: string;
      ALeft, ATop, AWidth: Integer; AHandler: TNotifyEvent): TButton;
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

constructor THubForm.Create(AOwner: TComponent);
var
  Header, SidePnl, CardPnl: TPanel;
  Title, Sub: TLabel;
begin
  inherited Create(AOwner);
  Caption := 'HydraDragon Antivirus';
  Width := 760;
  Height := 520;
  Position := poScreenCenter;
  Constraints.MinWidth := 700;
  Constraints.MinHeight := 460;
  Color := RGBToColor(250, 251, 252);
  Font.Name := 'Segoe UI';
  Font.Height := -12;
  Font.Color := RGBToColor(30, 40, 55);
  ShowInTaskBar := stAlways;
  BorderStyle := bsSingle;

  Header := TPanel.Create(Self);
  Header.Parent := Self;
  Header.Align := alTop;
  Header.Height := 64;
  Header.BevelOuter := bvNone;
  Header.Color := RGBToColor(15, 23, 42);
  Header.ParentColor := False;
  Title := TLabel.Create(Self);
  Title.Parent := Header;
  Title.Left := 24;
  Title.Top := 10;
  Title.Caption := 'HydraDragon Antivirus';
  Title.Font.Height := -16;
  Title.Font.Style := [fsBold];
  Title.Font.Color := clWhite;
  Title.ParentColor := False;
  Title.ParentFont := False;
  Sub := TLabel.Create(Self);
  Sub.Parent := Header;
  Sub.Left := 24;
  Sub.Top := 36;
  Sub.Caption := 'Protection status and tools in one place';
  Sub.Font.Height := -10;
  Sub.Font.Color := RGBToColor(160, 175, 200);
  Sub.ParentColor := False;
  Sub.ParentFont := False;

  // Left navigation column.
  SidePnl := TPanel.Create(Self);
  SidePnl.Parent := Self;
  SidePnl.Align := alLeft;
  SidePnl.Width := 220;
  SidePnl.BevelOuter := bvNone;
  SidePnl.Color := clWhite;
  SidePnl.ParentColor := False;

  BtnScan := MakeNavButton(SidePnl, 'Scanner', 16, 20, 188, nil);
  BtnScan.OnClick := @Forward;
  BtnScan.Tag := 1;
  BtnQuar := MakeNavButton(SidePnl, 'Quarantine', 16, 60, 188, nil);
  BtnQuar.OnClick := @Forward;
  BtnQuar.Tag := 2;
  BtnRep := MakeNavButton(SidePnl, 'File Reputation', 16, 100, 188, nil);
  BtnRep.OnClick := @Forward;
  BtnRep.Tag := 3;
  BtnUpdates := MakeNavButton(SidePnl, 'Check for updates', 16, 140, 188, nil);
  BtnUpdates.OnClick := @Forward;
  BtnUpdates.Tag := 4;
  BtnWeb := MakeNavButton(SidePnl, 'Web Console...', 16, 180, 188, nil);
  BtnWeb.OnClick := @Forward;
  BtnWeb.Tag := 5;

  // Status cards on the right.
  CardPnl := TPanel.Create(Self);
  CardPnl.Parent := Self;
  CardPnl.Align := alClient;
  CardPnl.BevelOuter := bvNone;
  CardPnl.Color := RGBToColor(250, 251, 252);
  CardPnl.ParentColor := False;

  MakeCard(CardPnl, 'EDR Service', 'Checking...', 20, 20, StatusLbl);
  MakeCard(CardPnl, 'Protection', 'Active', 260, 20, ProtectionLbl);
  MakeCard(CardPnl, 'MITM All Traffic', 'Disabled', 20, 110, MitmLbl);
  MakeCard(CardPnl, 'Cloud Wait Mode', 'Enabled', 260, 110, CloudLbl);

  // Quick protection controls.
  BtnPause := MakeNavButton(CardPnl, 'Pause / Resume Protection', 20, 206, 200, nil);
  BtnPause.OnClick := @Forward;
  BtnPause.Tag := 6;
  BtnMitm := MakeNavButton(CardPnl, 'Toggle MITM All Traffic', 230, 206, 200, nil);
  BtnMitm.OnClick := @Forward;
  BtnMitm.Tag := 7;
  BtnCloud := MakeNavButton(CardPnl, 'Toggle Cloud Wait Mode', 20, 246, 200, nil);
  BtnCloud.OnClick := @Forward;
  BtnCloud.Tag := 8;

  InfoLbl := TLabel.Create(Self);
  InfoLbl.Parent := CardPnl;
  InfoLbl.Left := 20;
  InfoLbl.Top := 300;
  InfoLbl.Width := 460;
  InfoLbl.Height := 90;
  InfoLbl.WordWrap := True;
  InfoLbl.AutoSize := False;
  InfoLbl.Caption :=
    'Quarantine: drop files directly in the Quarantine window or use ' +
    '"Quarantine File..." to isolate a sample manually.' + LineEnding +
    'Self-protection is enforced by the EDR kernel driver.' + LineEnding +
    'Critical Windows files are never quarantined automatically.';
  InfoLbl.Font.Color := RGBToColor(90, 100, 115);
  InfoLbl.ParentColor := False;
  InfoLbl.ParentFont := False;
end;

function THubForm.MakeCard(AParent: TWinControl; const ATitle, AInitial: string;
  ALeft, ATop: Integer; out AValueLbl: TLabel): TPanel;
var
  TitleLbl: TLabel;
begin
  Result := TPanel.Create(Self);
  Result.Parent := AParent;
  Result.Left := ALeft;
  Result.Top := ATop;
  Result.Width := 220;
  Result.Height := 76;
  Result.BevelOuter := bvNone;
  Result.Color := clWhite;
  Result.ParentColor := False;

  TitleLbl := TLabel.Create(Self);
  TitleLbl.Parent := Result;
  TitleLbl.Left := 14;
  TitleLbl.Top := 10;
  TitleLbl.Caption := ATitle;
  TitleLbl.Font.Height := -10;
  TitleLbl.Font.Color := RGBToColor(100, 110, 125);
  TitleLbl.ParentColor := False;
  TitleLbl.ParentFont := False;

  AValueLbl := TLabel.Create(Self);
  AValueLbl.Parent := Result;
  AValueLbl.Left := 14;
  AValueLbl.Top := 32;
  AValueLbl.Width := 192;
  AValueLbl.Height := 30;
  AValueLbl.AutoSize := False;
  AValueLbl.Caption := AInitial;
  AValueLbl.Font.Height := -14;
  AValueLbl.Font.Style := [fsBold];
  AValueLbl.Font.Color := RGBToColor(20, 30, 45);
  AValueLbl.ParentColor := False;
  AValueLbl.ParentFont := False;
end;

function THubForm.MakeNavButton(AParent: TWinControl; const ACaption: string;
  ALeft, ATop, AWidth: Integer; AHandler: TNotifyEvent): TButton;
begin
  Result := TButton.Create(Self);
  Result.Parent := AParent;
  Result.Left := ALeft;
  Result.Top := ATop;
  Result.Width := AWidth;
  Result.Height := 32;
  Result.Caption := ACaption;
  Result.OnClick := AHandler;
end;

procedure THubForm.SetStatus(const AService, AProtection, AMitm, ACloud: string);
begin
  if StatusLbl <> nil then
    StatusLbl.Caption := AService;
  if ProtectionLbl <> nil then
    ProtectionLbl.Caption := AProtection;
  if MitmLbl <> nil then
    MitmLbl.Caption := AMitm;
  if CloudLbl <> nil then
    CloudLbl.Caption := ACloud;
end;

procedure THubForm.Forward(Sender: TObject);
var
  tag: Integer;
begin
  if Sender is TComponent then
    tag := TComponent(Sender).Tag
  else
    tag := 0;
  case tag of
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
