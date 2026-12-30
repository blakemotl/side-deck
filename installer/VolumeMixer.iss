; Side Deck installer.
;
; Build modes (pass via ISCC /D flag):
;   Production (default): ISCC VolumeMixer.iss
;     -> installs to {localappdata}\Programs\VolumeMixer, registers task "VolumeMixer"
;   Test:                 ISCC /DTESTMODE=1 VolumeMixer.iss
;     -> installs to {localappdata}\Programs\VolumeMixerTest, registers task "VolumeMixerTest",
;        ships a config.env pinned to localhost:5099 so it can never collide with a real,
;        already-running production instance on the same machine.

#ifdef TESTMODE
  #define AppNameStr "Side Deck (Test)"
  #define OldNameStr "Volume Mixer (Test)"
  #define SetupName "VolumeMixerTestSetup"
  #define TaskName "VolumeMixerTest"
  #define OutDir "..\build"
  #define DirName "VolumeMixerTest"
  #define DefaultPort "5099"
  ; Own AppId: Inno reuses the previous install folder of the same AppId, so sharing one
  ; would make a production install land in the test folder (and vice versa).
  #define AppGuid "{{6E0B7C52-3A1D-4F0E-9C57-2B8D41F6A9E3}"
#else
  #define AppNameStr "Side Deck"
  ; Its first name. The folder, task and EXE still use it, so existing installs upgrade in place.
  #define OldNameStr "Volume Mixer"
  #define SetupName "SideDeckSetup"
  #define TaskName "VolumeMixer"
  #define OutDir "..\release"
  #define DirName "VolumeMixer"
  #define DefaultPort "5000"
  #define AppGuid "{{DB843EBB-B768-4D31-BD71-24241C705888}"
#endif

; The version comes from src\Program.cs, by way of build.ps1.
#ifndef AppVersion
  #error Build with build.ps1
#endif

[Setup]
AppId={#AppGuid}
AppName={#AppNameStr}
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\{#DirName}
; One question, then it installs. /DIR= still picks another folder.
DisableDirPage=yes
DisableReadyPage=yes
DisableProgramGroupPage=yes
WizardStyle=modern
WizardSmallImageFile=icon.png
WizardImageFile=side.png
; StopMixer does this. Setup's own check briefly shows an extra page.
CloseApplications=no
PrivilegesRequired=lowest
OutputDir={#OutDir}
OutputBaseFilename={#SetupName}
Compression=lzma2
SolidCompression=yes
SetupIconFile=..\web\app_icon.ico
UninstallDisplayIcon={app}\VolumeMixer.exe
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 1903: the first version that includes .NET Framework 4.8.
MinVersion=10.0.18362

[Messages]
WizardInstalling=Installing
InstallingLabel=This takes a few seconds.
FinishedHeadingLabel=[name] is ready

[InstallDelete]
; Versions before 2.0 bundled Python here.
Type: filesandordirs; Name: "{app}\_internal"
; Now part of the mixer itself.
Type: files; Name: "{app}\register_task.ps1"
Type: files; Name: "{app}\unregister_task.ps1"
Type: files; Name: "{userprograms}\{#OldNameStr}.lnk"

[Files]
Source: "..\build\VolumeMixer.exe"; DestDir: "{app}"; Flags: ignoreversion
#ifdef TESTMODE
Source: "config.test.env"; DestDir: "{app}"; DestName: "config.env"; Flags: onlyifdoesntexist
#endif

[Icons]
Name: "{userprograms}\{#AppNameStr}"; Filename: "{app}\VolumeMixer.exe"

[Run]
Filename: "{app}\VolumeMixer.exe"; Parameters: "--register-task {#TaskName}"; StatusMsg: "Starting Side Deck..."; BeforeInstall: ApplyNetworkChoice
Filename: "{app}\VolumeMixer.exe"; Description: "Open Side Deck"; Flags: postinstall nowait skipifsilent

[UninstallRun]
Filename: "{app}\VolumeMixer.exe"; Parameters: "--unregister-task {#TaskName}"; RunOnceId: "UnregisterTask"
; Its private keys live in the Windows key store, not in a file.
Filename: "{app}\VolumeMixer.exe"; Parameters: "--remove-keys"; RunOnceId: "RemoveKeys"

[UninstallDelete]
; Things the mixer creates itself: private keys and logs shouldn't outlive it.
; config.env is left alone, since it may have been edited by hand.
Type: filesandordirs; Name: "{app}\home_cert"
Type: files; Name: "{app}\*.ts.net.key"
Type: files; Name: "{app}\*.ts.net.crt"
Type: files; Name: "{app}\server.log"
Type: files; Name: "{app}\server.log.1"
Type: files; Name: "{app}\server.url"
Type: filesandordirs; Name: "{app}\update"

[Code]
#include "network.iss"

function MixerIsRunning: Boolean;
var
  Exe: TFileStream;
begin
  Result := False;
  if FileExists(ExpandConstant('{app}\VolumeMixer.exe')) then
    try
      Exe := TFileStream.Create(ExpandConstant('{app}\VolumeMixer.exe'), fmOpenReadWrite);
      Exe.Free;
    except
      Result := True;              // Windows doesn't let a running program be changed
    end;
end;

// For a copy someone started by hand. Goes by path, so another install is never touched.
procedure CloseByPath;
var
  Locator, Service, Found, Process: Variant;
  I: Integer;
begin
  try
    Locator := CreateOleObject('WbemScripting.SWbemLocator');
    Service := Locator.ConnectServer('.', 'root\CIMV2');
    Found := Service.ExecQuery('SELECT * FROM Win32_Process WHERE Name = "VolumeMixer.exe"');
    for I := 0 to Found.Count - 1 do begin
      Process := Found.ItemIndex(I);
      if not VarIsNull(Process.ExecutablePath) then
        if CompareText(Process.ExecutablePath, ExpandConstant('{app}\VolumeMixer.exe')) = 0 then
          Process.Terminate(0);
    end;
  except
    Log('Could not close a running copy: ' + GetExceptionMessage);
  end;
end;

// A running copy locks its files. Normally its task started it.
procedure StopMixer;
var
  Service: Variant;
  I: Integer;
begin
  try
    Service := CreateOleObject('Schedule.Service');
    Service.Connect;
    Service.GetFolder('\').GetTask('{#TaskName}').Stop(0);
  except
    Log('No task to stop: ' + GetExceptionMessage);
  end;
  for I := 1 to 50 do begin
    if not MixerIsRunning then
      Exit;
    if I = 20 then
      CloseByPath;
    Sleep(100);
  end;
end;

procedure InitializeWizard;
begin
  CreateNetworkPage;
  WizardForm.FilenameLabel.Visible := False;      // paths flashing by
end;

var
  NetworkPreselected, Upgrading: Boolean;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if PageID = NetworkPage.ID then begin
    // Here, before the page shows, so the selection doesn't visibly jump. Not in InitializeWizard:
    // the install folder (and its config.env) isn't known until now.
    if not NetworkPreselected then
      PreselectNetwork;
    NetworkPreselected := True;
    Result := KeepCustomMode;
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = NetworkPage.ID) and TailscaleButton.Checked and not WizardSilent then
    Result := TailscaleReady;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then begin
    Upgrading := FileExists(ExpandConstant('{app}\VolumeMixer.exe'));
    if Upgrading then
      StopMixer;
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = NetworkPage.ID then
    WizardForm.NextButton.Caption := SetupMessage(msgButtonInstall);
  if CurPageID = wpFinished then begin
    if FirewallNote <> '' then
      WizardForm.FinishedLabel.Caption := FirewallNote
    else if Upgrading then
      WizardForm.FinishedLabel.Caption := 'The new version is running.'
    else
      WizardForm.FinishedLabel.Caption := 'Set a password, then add your iPad or phone.';
    WizardForm.FinishedLabel.AdjustHeight;
    WizardForm.RunList.Top := WizardForm.FinishedLabel.Top + WizardForm.FinishedLabel.Height + ScaleY(16);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    StopMixer;                     // let it close first, or its files are locked and stay behind
    RemoveFirewallRule;            // the mixer does this, so before it's deleted
  end;
end;
