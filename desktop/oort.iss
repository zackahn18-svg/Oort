[Setup]
AppName=Oort
AppVersion=0.5.0
DefaultDirName={localappdata}\Programs\Oort
PrivilegesRequired=lowest
ChangesAssociations=yes
OutputDir=..\dist
OutputBaseFilename=Oort-Setup
UninstallDisplayIcon={app}\oort.exe
[Files]
Source: "..\dist\oort.exe"; DestDir: "{app}"; Flags: ignoreversion
[Icons]
Name: "{userprograms}\Oort"; Filename: "{app}\oort.exe"
[Registry]
Root: HKCU; Subkey: "Software\Classes\.oort\OpenWithProgids"; ValueType: string; ValueName: "Oort.Invitation"; ValueData: ""; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Classes\.oort"; ValueType: string; ValueData: "Oort.Invitation"; Flags: createvalueifdoesntexist uninsdeletevalue
Root: HKCU; Subkey: "Software\Classes\Oort.Invitation"; ValueType: string; ValueData: "Oort Invitation"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Oort.Invitation\shell\open\command"; ValueType: string; ValueData: """{app}\oort.exe"" --open-invite ""%1"""
