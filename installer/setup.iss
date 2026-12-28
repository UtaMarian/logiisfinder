; Built by build.ps1. Copies files only: no service, driver, firewall rule or IIS change.
#ifndef AppVersion
  #define AppVersion "1.1.0"
#endif
[Setup]
AppId={{8E0C6B1D-4B0D-4C0B-9B7B-5A2B3F1C7D21}
AppName=IIS Log Finder
AppVersion={#AppVersion}
AppPublisher=IIS Log Finder
DefaultDirName={autopf}\IIS Log Finder
DefaultGroupName=IIS Log Finder
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.14393
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern dynamic
SetupIconFile=..\src\IISLogFinder.App\app.ico
CloseApplications=yes
UninstallDisplayIcon={app}\IISLogFinder.exe
OutputDir=..\dist
OutputBaseFilename=IISLogFinder-{#AppVersion}-setup

[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"; Flags: unchecked

[InstallDelete]
; Removes program files of an older version so no outdated library stays behind.
Type: files; Name: "{app}\*.dll"

[Files]
Source: "..\dist\app\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{group}\IIS Log Finder"; Filename: "{app}\IISLogFinder.exe"
Name: "{autodesktop}\IIS Log Finder"; Filename: "{app}\IISLogFinder.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\IISLogFinder.exe"; Description: "Start IIS Log Finder"; Flags: nowait postinstall skipifsilent
