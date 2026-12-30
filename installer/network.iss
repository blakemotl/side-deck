// "Connection" page, config.env and the Windows Firewall rule.
// Included into the [Code] section of VolumeMixer.iss.
//
// Command line (silent installs):
//   /NETWORK=home       reachable from the home network (HTTPS with the mixer's own certificate)
//   /NETWORK=tailscale  reachable over Tailscale only
//   /NOFIREWALL         don't touch Windows Firewall (you manage the rule yourself)
// Without /NETWORK an upgrade keeps its current mode and a new silent install uses Tailscale,
// the choice that opens nothing on the local network.

const
  FirewallKey = 'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules';
  RuleName = '{#AppNameStr} (Home network)';
  OldRuleName = '{#OldNameStr} (Home network)';

var
  NetworkPage: TWizardPage;
  HomeButton, TailscaleButton: TNewRadioButton;
  FirewallNote: String;

// ---- config.env ----

function ConfigValue(const FileName, Key, Default: String): String;
var
  Lines: TArrayOfString;
  I, P: Integer;
  Line: String;
begin
  Result := Default;
  if not LoadStringsFromFile(FileName, Lines) then
    Exit;
  for I := 0 to GetArrayLength(Lines) - 1 do begin
    Line := Trim(Lines[I]);
    P := Pos('=', Line);
    if (P > 0) and (Copy(Line, 1, 1) <> '#') and (Trim(Copy(Line, 1, P - 1)) = Key) then begin
      Result := Trim(Copy(Line, P + 1, Length(Line)));   // the first one wins, as in Config.ReadFile
      Exit;
    end;
  end;
end;

// Changes only the BIND_MODE line; every other line is kept as it is.
function SetBindMode(const FileName, Mode: String): Boolean;
var
  Lines: TArrayOfString;
  I, P, N: Integer;
  Line: String;
begin
  if not FileExists(FileName) then begin
    SetArrayLength(Lines, 2);
    Lines[0] := '# lan = home network, tailscale = Tailscale only, localhost = this PC only';
    Lines[1] := 'BIND_MODE=' + Mode;
    Result := SaveStringsToUTF8FileWithoutBOM(FileName, Lines, False);
    Exit;
  end;
  Result := LoadStringsFromFile(FileName, Lines);
  if not Result then
    Exit;
  N := GetArrayLength(Lines);
  for I := 0 to N - 1 do begin
    Line := Trim(Lines[I]);
    P := Pos('=', Line);
    if (P > 0) and (Copy(Line, 1, 1) <> '#') and (Trim(Copy(Line, 1, P - 1)) = 'BIND_MODE') then begin
      Lines[I] := 'BIND_MODE=' + Mode;
      Result := SaveStringsToUTF8FileWithoutBOM(FileName, Lines, False);
      Exit;
    end;
  end;
  SetArrayLength(Lines, N + 1);
  Lines[N] := 'BIND_MODE=' + Mode;
  Result := SaveStringsToUTF8FileWithoutBOM(FileName, Lines, False);
end;

function ConfigFile: String;
begin
  Result := ExpandConstant('{app}\config.env');
end;

function PortNumber: String;
begin
  Result := IntToStr(StrToIntDef(ConfigValue(ConfigFile, 'PORT', '{#DefaultPort}'), {#DefaultPort}));
end;

// The mode this copy uses now, or '' for a new install.
function InstalledMode: String;
begin
  Result := '';
  if FileExists(ConfigFile) then
    Result := Lowercase(ConfigValue(ConfigFile, 'BIND_MODE', 'tailscale'))
  else if FileExists(ExpandConstant('{app}\VolumeMixer.exe')) then
    Result := 'tailscale';
end;

// ---- firewall ----

// Windows' own rule list is readable without admin rights. Value format, not localised:
// v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=5000|RA4=LocalSubnet|App=...|Name=...|
function FirewallRuleExists(const Name, ExePath, Port: String): Boolean;
var
  Names: TArrayOfString;
  I: Integer;
  Rule: String;
begin
  Result := False;
  if not RegGetValueNames(HKEY_LOCAL_MACHINE, FirewallKey, Names) then
    Exit;
  for I := 0 to GetArrayLength(Names) - 1 do
    if RegQueryStringValue(HKEY_LOCAL_MACHINE, FirewallKey, Names[I], Rule) then begin
      Rule := Lowercase(Rule);
      if (Pos('|name=' + Lowercase(Name) + '|', Rule) > 0) and
         ((ExePath = '') or (Pos('|app=' + Lowercase(ExePath) + '|', Rule) > 0)) and
         ((Port = '') or (Pos('|lport=' + Port + '|', Rule) > 0)) and
         (Pos('|active=true|', Rule) > 0) then begin
        Result := True;
        Exit;
      end;
    end;
end;

// One Windows admin prompt, which names Side Deck. False if it was declined or failed.
function ChangeFirewall(const Params: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := ShellExec('runas', ExpandConstant('{app}\VolumeMixer.exe'), Params, '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) and
    (ResultCode = 0);
end;

function OnPublicNetwork: Boolean;
var
  ResultCode: Integer;
begin
  Result := Exec(ExpandConstant('{app}\VolumeMixer.exe'), '--public-network', '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) and
    (ResultCode = 7);
end;

procedure AllowThroughFirewall;
var
  Exe, Port, Profiles: String;
begin
  Exe := ExpandConstant('{app}\VolumeMixer.exe');
  Port := PortNumber;
  if FirewallRuleExists(RuleName, Exe, Port) or FirewallRuleExists(OldRuleName, Exe, Port) then
    Exit;                                          // upgrades don't ask again
  Profiles := 'private';
  if OnPublicNetwork then
    if SuppressibleMsgBox('Windows has this network marked as Public. Is it your home network?' + #13#10#13#10 +
        'Yes lets devices connect, but on other Public networks they could reach the sign-in page too. ' +
        'Marking your home network as Private in Windows Settings avoids that.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
      Profiles := 'any';
  if not (ChangeFirewall('--allow-firewall "' + RuleName + '" ' + Port + ' ' + Profiles) and
          FirewallRuleExists(RuleName, Exe, Port)) then
    FirewallNote := 'Other devices can''t connect yet: Windows Firewall wasn''t changed. ' +
      'Run this installer again and approve the prompt.';
end;

procedure RemoveFirewallRule;
begin
  if FirewallRuleExists(RuleName, '', '') or FirewallRuleExists(OldRuleName, '', '') then
    ChangeFirewall('--remove-firewall');
end;

// ---- wizard ----

function RequestedMode: String;
begin
  Result := Lowercase(ExpandConstant('{param:NETWORK|}'));
  if (Result = 'home') or (Result = 'lan') then
    Result := 'lan'
  else if Result <> 'tailscale' then
    Result := '';
end;

function SkipFirewall: Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/NOFIREWALL') = 0 then
      Result := True;
end;

procedure DescriptionClick(Sender: TObject);
begin
  if TNewStaticText(Sender).Tag = 1 then
    HomeButton.Checked := True
  else
    TailscaleButton.Checked := True;
end;

function AddOption(const Name, Description: String; const Top, Tag: Integer): TNewRadioButton;
var
  Text: TNewStaticText;
begin
  Result := TNewRadioButton.Create(NetworkPage);
  Result.Parent := NetworkPage.Surface;
  Result.Caption := Name;
  Result.Top := Top;
  Result.Width := NetworkPage.SurfaceWidth;
  Result.Height := ScaleY(20);
  Text := TNewStaticText.Create(NetworkPage);
  Text.Parent := NetworkPage.Surface;
  Text.Caption := Description;
  Text.Left := ScaleX(15);
  Text.Top := Top + Result.Height + ScaleY(1);
  Text.Tag := Tag;
  Text.OnClick := @DescriptionClick;
end;

// Plain radio buttons: Setup's own option list redraws completely, and visibly, on every click.
procedure CreateNetworkPage;
begin
  NetworkPage := CreateCustomPage(wpSelectDir, 'Connection', 'How will your iPad or phone reach this PC?');
  HomeButton := AddOption('Home network', 'At home only. Windows will ask for approval.', ScaleY(8), 1);
  TailscaleButton := AddOption('Tailscale', 'Works anywhere. Needs Tailscale on both devices.', ScaleY(60), 2);
end;

procedure PreselectNetwork;
var
  Mode: String;
begin
  Mode := RequestedMode;
  if Mode = '' then
    Mode := InstalledMode;
  if (Mode = '') and not FileExists(ExpandConstant('{commonpf}\Tailscale\tailscale.exe')) then
    Mode := 'lan';
  HomeButton.Checked := Mode = 'lan';
  TailscaleButton.Checked := Mode <> 'lan';
end;

// Asked when Install is clicked. Without Tailscale the mixer still installs, but only this PC can open it.
function TailscaleReady: Boolean;
var
  Exe, Problem, Advice: String;
  ResultCode: Integer;
begin
  Exe := ExpandConstant('{commonpf}\Tailscale\tailscale.exe');
  if not FileExists(Exe) then begin
    Problem := 'Tailscale isn''t installed';
    Advice := 'Install it from tailscale.com on this PC and on your iPad or phone, and sign in with the same account.';
  end else if not Exec(Exe, 'status', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then begin
    Problem := 'Tailscale isn''t connected';
    Advice := 'Open Tailscale on this PC and connect.';
  end;
  Result := (Problem = '') or
    (TaskDialogMsgBox(Problem, Advice + ' Or go back and choose Home network.' + #13#10#13#10 +
      'Until then, Side Deck only works on this PC.', mbInformation, MB_YESNO, ['Install anyway', 'Go back'], 0) = IDYES);
end;

// A copy set to localhost (or anything else by hand) keeps that setting unless told otherwise.
function KeepCustomMode: Boolean;
var
  Mode: String;
begin
  Mode := InstalledMode;
  Result := (RequestedMode = '') and (Mode <> '') and (Mode <> 'lan') and (Mode <> 'tailscale');
end;

function ChosenMode: String;
begin
  if RequestedMode <> '' then
    Result := RequestedMode
  else if KeepCustomMode then
    Result := InstalledMode
  else if WizardSilent then begin
    Result := InstalledMode;
    if Result = '' then
      Result := 'tailscale';
  end else if HomeButton.Checked then
    Result := 'lan'
  else
    Result := 'tailscale';
end;

// Runs after the files are in place and before the mixer starts. The firewall rule has to
// exist first, or Windows shows its own prompt as soon as the mixer opens its port.
procedure ApplyNetworkChoice;
var
  Mode: String;
begin
  Mode := ChosenMode;
  if not FileExists(ConfigFile) or (InstalledMode <> Mode) then
    if not SetBindMode(ConfigFile, Mode) then
      SuppressibleMsgBox('Could not save the network choice to ' + ConfigFile + '.', mbError, MB_OK, IDOK);
  if SkipFirewall then
    Exit;
  if Mode = 'lan' then
    AllowThroughFirewall
  else
    RemoveFirewallRule;
end;
