; Antiwire installer.
;
; Build the payload before compiling this script (or run the Packages workflow):
;
;   cargo build --release -p antiwire-daemon      (from src\antiwire-rs)
;   bun install && bun run package:dir            (from src\antiwire-client)
;   ISCC installer.iss                            (from repo root)
;
; The client is an Electron app directory whose executable is `antiwire`
; (executableName in src\antiwire-client\electron-builder.yml).
; The daemon must be a --release build. `antiwire-daemon` keys two behaviours off
; `cfg!(debug_assertions)`: a debug binary refuses to register with the SCM at all
; (`run_as_service` in main.rs) and resolves its data directory under the calling
; account's LocalAppData instead of C:\ProgramData\Antiwire.

; The product version. CI passes /DAppVersion=<version> from the release tag. It names the
; versioned install tree, so it must match the version the payload was built with;
; scripts/check-versions.mjs enforces that. A local build uses the default.
#ifndef AppVersion
#define AppVersion "0.1.0"
#endif

; The Rust target the payload was built for. CI builds each architecture with
; `cargo build --target <triple>` and passes /DTargetTriple=<triple>, which puts the binaries
; under target\<triple>\release. A local build without --target uses target\release and x64.
;
; ISPP evaluates an #elif inside a skipped #ifdef block, so an undefined TargetTriple
; failed with "Undeclared identifier". Defaulting it to "" keeps every branch evaluable.
#ifndef TargetTriple
  #define TargetTriple ""
#endif
#define InstallArch "x64"
#if TargetTriple == ""
  #define ReleaseDir "target\release"
#elif TargetTriple == "x86_64-pc-windows-msvc"
  #define ReleaseDir "target\" + TargetTriple + "\release"
#elif TargetTriple == "aarch64-pc-windows-msvc"
  #define ReleaseDir "target\" + TargetTriple + "\release"
  #define InstallArch "arm64"
#else
  #error Unsupported TargetTriple
#endif
; electron-builder's unpacked app for the same architecture.
#if InstallArch == "arm64"
  #define ClientDir "src\antiwire-client\dist\win-arm64-unpacked"
#else
  #define ClientDir "src\antiwire-client\dist\win-unpacked"
#endif

#define ServiceName "AntiwireDaemon"
; Must match LOCK_NAME in antiwire-daemon/src/update_helper.rs.
#define UpdateMutex "Global\AntiwireUpdateHelper"
; Must match IPC_CLIENT_GROUP in antiwire-proto: only its members can read ipc.token.
#define ClientGroup "Antiwire Users"
#define ServiceDisplay "Antiwire Daemon"
#define DaemonExe "antiwire-daemon.exe"
#define ClientExe "antiwire.exe"

[Setup]
AppName=Antiwire
AppVersion={#AppVersion}
DefaultDirName={autopf}\Antiwire
DefaultGroupName=Antiwire
OutputDir=Output
OutputBaseFilename=AntiwireInstaller
Compression=lzma
SolidCompression=yes
; Each installer runs only on the architecture its payload was built for. The x64 build
; would run emulated on ARM64, where its WinDivert driver cannot load. The ARM64 daemon is
; built without WinDivert and never downloads it.
ArchitecturesAllowed={#InstallArch}
ArchitecturesInstallIn64BitMode={#InstallArch}
PrivilegesRequired=admin
SetupLogging=yes
; Windows 10 version 2004 (build 19041): the daemon sets adapter DNS through
; GetInterfaceDnsSettings and SetInterfaceDnsSettings, which first shipped there.
MinVersion=10.0.19041
; Through the `current` junction (see PointCurrentAtThisVersion), which self-updates repoint.
UninstallDisplayIcon={app}\current\ui\{#ClientExe}

[Files]
; Each release installs into its own version tree, which update helpers run from and the
; shortcut reaches through the `current` junction. Self-updates add further trees and move the
; junction themselves, so the uninstaller removes all of `versions`.
Source: "src\antiwire-rs\{#ReleaseDir}\{#DaemonExe}"; DestDir: "{app}\versions\{#AppVersion}\daemon"; Flags: ignoreversion
; The whole Electron app directory: antiwire.exe, its runtime, and resources\app.asar.
Source: "{#ClientDir}\*"; DestDir: "{app}\versions\{#AppVersion}\ui"; Flags: ignoreversion recursesubdirs createallsubdirs
; The daemon the service runs, at one path for every version, because Windows Firewall,
; Defender and the event log tell programs apart by path. Last, so that a failed copy of the
; files above has not replaced it.
Source: "src\antiwire-rs\{#ReleaseDir}\{#DaemonExe}"; DestDir: "{app}"; Flags: ignoreversion; BeforeInstall: SetLiveDaemonAside

[InstallDelete]
; Versions before this layout kept the daemon and client in {app}\Daemon and {app}\UI.
; Nothing points there any more, and leaving them would keep two copies of each binary.
Type: filesandordirs; Name: "{app}\Daemon"
Type: filesandordirs; Name: "{app}\UI"

[Dirs]
; Created here so the ACL below is in place before the daemon first runs; left behind on
; uninstall because it holds the user's rules, history, and downloaded blocklists.
; `Permissions:` is deliberately not used — it only adds ACEs and cannot drop the ones
; inherited from C:\ProgramData, which is the whole point of the icacls call in [Code].
Name: "{commonappdata}\Antiwire"
Name: "{commonappdata}\Antiwire\geoip"
Name: "{commonappdata}\Antiwire\blocklists"

[Icons]
; The AppUserModelID matches app.setAppUserModelId() so toasts are attributed to Antiwire.
Name: "{group}\Antiwire";Filename: "{app}\current\ui\{#ClientExe}"; AppUserModelID: "com.antiwire.client"

[Run]
; Never elevated, as the client is not. Setup may have to ask for a new sign-in first, as only
; then can the client read the daemon's token.
Filename: "{app}\current\ui\{#ClientExe}"; Description: "{cm:LaunchProgram,Antiwire}"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: CanLaunchClient

[UninstallDelete]
; Self-updates add version trees that Inno never installed, so the whole directory goes
; rather than the files this script recorded. The junction goes first; Inno removes a
; junction without following it.
Type: filesandordirs; Name: "{app}\current"
Type: filesandordirs; Name: "{app}\versions"
; What an update that was cut short leaves, and the daemon's link to run its reaper from.
Type: filesandordirs; Name: "{app}\current.new"
Type: filesandordirs; Name: "{app}\current.old"
Type: files; Name: "{app}\{#DaemonExe}.new"
Type: files; Name: "{app}\{#DaemonExe}.old"
Type: files; Name: "{app}\antiwire-reaper.exe"
; The update state describes the installed versions, so it is removed with them. The rest
; of the data directory is kept, as above; the updates folder is staging only.
Type: files; Name: "{commonappdata}\Antiwire\install-state.json"
Type: filesandordirs; Name: "{commonappdata}\Antiwire\updates"

[Code]
const
  DataDir = '{commonappdata}\Antiwire';

  { What `antiwire-daemon --prepare-install` exits with: Refusal in prepare_install.rs. }
  UPDATE_RUNNING     = 3;
  UPDATE_INTERRUPTED = 4;
  NOT_STOPPED        = 5;
  DNS_NOT_RESTORED   = 6;
  BACKUP_NOT_KEPT    = 7;

  { winerror.h, as sc.exe exits with them. }
  ERROR_ALREADY_EXISTS         = 183;
  ERROR_SERVICE_DOES_NOT_EXIST = 1060;
  ERROR_SERVICE_NOT_ACTIVE     = 1062;

  { The daemon's own stop budget is ~20s (SHUTDOWN_REVERT_TIMEOUT 4s for the adapter DNS
    restore and firewall rule removal, then SHUTDOWN_DRAIN_TIMEOUT 15s), and it reports a
    30s wait hint to the SCM. 90s leaves room for a machine under load without hanging
    the uninstaller indefinitely. }
  StopTimeoutMs   = 90000;
  StartTimeoutMs  = 60000;
  DeleteTimeoutMs = 15000;
  PollIntervalMs  = 500;

  { Pinned to the documented Windows default. The daemon accepts SERVICE_ACCEPT_PRESHUTDOWN
    precisely so that a machine shutdown grants it a per-service budget instead of the
    shared 5s WaitToKillServiceTimeout; writing the value explicitly keeps that budget from
    being cut by an image or tuning tool that lowered the machine-wide default. }
  PreshutdownTimeoutMs = 180000;

  { How long the service control manager waits before it starts a daemon that died again,
    and how long the daemon must then run for its failure count to start over.

    The wait is longer than the update helper needs to notice a new build that dies and
    put the previous one back: it checks the service for SETTLE_TIME, 15s, after a start
    (antiwire-update, service_control.rs). So the restart of a failed build can only arrive
    once the previous build is running again, where StartService does nothing. Until the
    restart, the reaper has put adapter DNS back, so the machine resolves names unfiltered. }
  FailureRestartDelayMs  = 60000;
  FailureResetPeriodSecs = 86400;

var
  { The update helper's mutex while this process holds it, and 0 otherwise. }
  UpdateLock: THandle;
  { Setup stopped the installed daemon and has not started one since. }
  DaemonStopped: Boolean;
  { The previous daemon is at LiveDaemon + '.old', and the new one does not run yet. }
  LiveDaemonAside: Boolean;
  { The person installing cannot use the daemon before they sign in again. }
  SignInAgain: Boolean;

function CreateMutexW(lpMutexAttributes: Cardinal; bInitialOwner: Boolean; lpName: String): THandle;
  external 'CreateMutexW@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

function Sc(const Params: String): Integer;
var
  ResultCode: Integer;
begin
  if not Exec(ExpandConstant('{sys}\sc.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
  Log('sc.exe ' + Params + ' -> ' + IntToStr(ResultCode));
  Result := ResultCode;
end;

{ Runs sc.exe with Command on the service until it exits with Target. `interrogate` exits with
  0 while the service runs, and ERROR_SERVICE_NOT_ACTIVE once it has stopped. }
function WaitForSc(const Command: String; Target, TimeoutMs: Integer): Boolean;
var
  Waited: Integer;
begin
  Waited := 0;
  Result := Sc(Command + ' {#ServiceName}') = Target;
  while not Result and (Waited < TimeoutMs) do
  begin
    Sleep(PollIntervalMs);
    Waited := Waited + PollIntervalMs;
    Result := Sc(Command + ' {#ServiceName}') = Target;
  end;
end;

{ Deletes the registration and waits for the SCM to drop it. A service still marked for
  deletion makes the next `sc create` fail with ERROR_SERVICE_MARKED_FOR_DELETE. }
procedure DeleteDaemonService;
begin
  Sc('delete {#ServiceName}');
  WaitForSc('query', ERROR_SERVICE_DOES_NOT_EXIST, DeleteTimeoutMs);
end;

{ Has Daemon stop the service and put adapter DNS back. Returns its exit code, 0 when it did. }
function PrepareInstall(const Daemon, Options: String): Integer;
var
  ResultCode: Integer;
begin
  if not Exec(Daemon, '--prepare-install' + Options + ' --data-dir "' + ExpandConstant(DataDir) + '"',
              '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
  Log(Daemon + ' --prepare-install' + Options + ' -> ' + IntToStr(ResultCode));
  Result := ResultCode;
end;

{ Keeps update helpers out from PrepareInstall, which checks for them, until this process is
  done. Returns False when one started in between. As in the helper, the mutex existing is what
  makes it taken. }
function HoldUpdateLock: Boolean;
begin
  UpdateLock := CreateMutexW(0, False, '{#UpdateMutex}');
  Result := (UpdateLock <> 0) and (DLLGetLastError <> ERROR_ALREADY_EXISTS);
end;

procedure ReleaseUpdateLock;
begin
  if UpdateLock <> 0 then
    CloseHandle(UpdateLock);
  UpdateLock := 0;
end;

{ Locks down C:\ProgramData\Antiwire.

  Inherited from C:\ProgramData, this tree would grant BUILTIN\Users read on every file
  plus the right to create subdirectories — which would let any standard user plant files
  under geoip\ and blocklists\ that the SYSTEM daemon then parses. Dropping inheritance
  removes the create rights and the CREATOR OWNER full-control ACE.

  Users keeps read+execute because the client is an asInvoker process that reads ipc.crt
  out of this directory and has to find ipc.token in it (see `ipc_directory()` in
  antiwire-ipc/src/auth.rs and `candidate_token_paths` in the client's credentials.rs).
  The files that must not be readable by every account carry their own DACL, set by the
  daemon when it writes them: ipc.token is readable only by the {#ClientGroup} group
  (see SetUpClientGroup), and db.key and the database by administrators. }
procedure SecureDataDir;
var
  Dir: String;
  ResultCode: Integer;
begin
  Dir := ExpandConstant(DataDir);
  Exec(ExpandConstant('{sys}\icacls.exe'),
       '"' + Dir + '" /inheritance:r' +
       ' /grant:r *S-1-5-18:(OI)(CI)F' +
       ' /grant:r *S-1-5-32-544:(OI)(CI)F' +
       ' /grant:r *S-1-5-32-545:(OI)(CI)RX',
       '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Log('icacls ' + Dir + ' -> ' + IntToStr(ResultCode));
end;

function Net(const Params: String): Integer;
var
  ResultCode: Integer;
begin
  if not Exec(ExpandConstant('{sys}\net.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
  Log('net.exe ' + Params + ' -> ' + IntToStr(ResultCode));
  Result := ResultCode;
end;

{ Runs a PowerShell script, written to Setup's own temp directory, which other accounts cannot
  write to. Returns its exit code, or -1 when it could not be run. }
function RunScript(const Name, Script, Params: String): Integer;
var
  Path: String;
  ResultCode: Integer;
begin
  Path := ExpandConstant('{tmp}\' + Name + '.ps1');
  if not SaveStringToFile(Path, Script, False) or
     not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
              '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + Path + '" ' + Params,
              '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
  Log(Name + ' -> ' + IntToStr(ResultCode));
  Result := ResultCode;
end;

{ Ends the clients of this install, for every user. A client keeps running in the tray when its
  window closes, so it cannot be asked to quit, and Setup's own check for files in use does not
  look in the trees of other versions. One that stays is no reason to stop Setup: it keeps
  running the old version, whose files the daemon removes later. }
procedure CloseClients;
begin
  RunScript('close-clients',
    'param([string]$Root)' + #13#10 +
    '$clients = @(Get-Process {#StringChange(ClientExe, ".exe", "")} -ErrorAction SilentlyContinue |' + #13#10 +
    '  Where-Object { $_.Path -and $_.Path.StartsWith("$Root\", ''OrdinalIgnoreCase'') })' + #13#10 +
    'if ($clients) {' + #13#10 +
    '  $clients | Stop-Process -Force -ErrorAction SilentlyContinue' + #13#10 +
    '  $clients | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue' + #13#10 +
    '}' + #13#10 +
    'exit 0' + #13#10,
    '-Root "' + RemoveBackslashUnlessRoot(ExpandConstant('{app}')) + '"');
end;

(* Creates the group whose members may use the daemon, and adds the person installing.
  Setup runs elevated, possibly under a different administrator account than the one
  signed in (an over-the-shoulder UAC prompt), so {username} is not necessarily the
  person at the keyboard. The owner of the shell in this session is.

  The script exits 0 when it added the account, 2 when the account was already a
  member (ERROR_MEMBER_IN_ALIAS, 0x80070562), and anything else on failure. net.exe
  exits 2 for every error, so membership goes through ADSI, which can tell those apart. Creating a group that already exists
  is the one net.exe failure that is expected. Membership applies from the next
  sign-in. *)
procedure SetUpClientGroup;
var
  ResultCode: Integer;
begin
  Net('localgroup "{#ClientGroup}" /add /comment:"Accounts allowed to use the Antiwire daemon."');

  ResultCode := RunScript('add-client-group-member',
    '$ErrorActionPreference = ''Stop''' + #13#10 +
    'try {' + #13#10 +
    '  $session = (Get-Process -Id $PID).SessionId' + #13#10 +
    '  $shell = Get-Process explorer -IncludeUserName -ErrorAction SilentlyContinue |' + #13#10 +
    '    Where-Object { $_.SessionId -eq $session -and $_.UserName } | Select-Object -First 1' + #13#10 +
    '  if (-not $shell) { exit 3 }' + #13#10 +
    '  $group = [ADSI]"WinNT://$env:COMPUTERNAME/{#ClientGroup},group"' + #13#10 +
    '  $member = "WinNT://" + $shell.UserName.Replace([char]92, [char]47)' + #13#10 +
    '  try { $group.Add($member) } catch {' + #13#10 +
    '    $code = $_.Exception.HResult' + #13#10 +
    '    if ($_.Exception.InnerException) { $code = $_.Exception.InnerException.HResult }' + #13#10 +
    '    if ($code -eq -2147023518) { exit 2 }' + #13#10 +
    '    exit 1' + #13#10 +
    '  }' + #13#10 +
    '  exit 0' + #13#10 +
    '} catch { exit 1 }' + #13#10,
    '');

  SignInAgain := ResultCode = 0;
  if SignInAgain then
    SuppressibleMsgBox('Your account was added to the "{#ClientGroup}" group. Sign out and ' +
                       'back in before opening Antiwire.',
                       mbInformation, MB_OK, IDOK)
  else if ResultCode <> 2 then
    SuppressibleMsgBox('Setup could not add your account to the "{#ClientGroup}" group, so ' +
                       'Antiwire will not be able to connect to its service. Add it from ' +
                       'Computer Management, or run in an administrator prompt:' + #13#10 + #13#10 +
                       'net localgroup "{#ClientGroup}" %USERNAME% /add',
                       mbError, MB_OK, IDOK);
end;

function CanLaunchClient: Boolean;
begin
  Result := not SignInAgain;
end;

{ Has the service control manager start the daemon again when its process dies, as systemd
  (Restart=on-failure) and launchd (KeepAlive) do. Without this a crash left the machine
  unfiltered until the next boot.

  SERVICE_FAILURE_ACTIONS (winsvc.h): a service has failed "when it terminates without
  reporting a status of SERVICE_STOPPED", so a stop, an update and an uninstall start
  nothing. The Nth failure runs the Nth action, and failures past the last action repeat
  it, so one action restarts the daemon after every failure. `sc failure` takes the reset
  period in seconds and each action's delay in milliseconds, and wants both options
  together. A daemon that reports stopped with an error, as one that cannot start does,
  has not failed in this sense and is left stopped. }
procedure ConfigureFailureRestart;
begin
  if Sc('failure {#ServiceName} reset= ' + IntToStr(FailureResetPeriodSecs) +
        ' actions= restart/' + IntToStr(FailureRestartDelayMs)) <> 0 then
    Log('could not set the service failure actions; a crashed daemon stays stopped');
end;

function LiveDaemon: String;
begin
  Result := ExpandConstant('{app}\{#DaemonExe}');
end;

{ Moves the previous daemon aside before Setup copies the new one, as Setup cannot bring back a
  file it replaced. An update cut short between two renames left it aside already. }
procedure SetLiveDaemonAside;
begin
  if FileExists(LiveDaemon) then
  begin
    DeleteFile(LiveDaemon + '.old');
    RenameFile(LiveDaemon, LiveDaemon + '.old');
  end;
  LiveDaemonAside := FileExists(LiveDaemon + '.old') and not FileExists(LiveDaemon);
  Log('previous daemon set aside: ' + IntToStr(Ord(LiveDaemonAside)));
end;

{ Registers the daemon, or points the registered service at it. An existing service is never
  deleted: until this runs it names the previous daemon, so an install that fails earlier
  leaves one that still starts.

  sc.exe takes everything after `binPath= ` as a single argument, so the executable path
  and its arguments are quoted inside that argument — the install directory contains a
  space by default, and an unquoted ImagePath is its own problem. --data-dir is passed
  explicitly even though `default_data_dir()` resolves to the same place in a release
  build, so the directory the ACL above was applied to is the one the daemon actually uses. }
function RegisterDaemonService: Boolean;
var
  Verb, ImagePath: String;
begin
  Verb := 'config';
  if Sc('query {#ServiceName}') = ERROR_SERVICE_DOES_NOT_EXIST then
    Verb := 'create';
  ImagePath := '\"' + LiveDaemon + '\"' +
               ' --data-dir \"' + ExpandConstant(DataDir) + '\"';

  Result := Sc(Verb + ' {#ServiceName}' +
               ' binPath= "' + ImagePath + '"' +
               ' DisplayName= "{#ServiceDisplay}"' +
               ' start= auto') = 0;

  if Result then
  begin
    Sc('description {#ServiceName} "Enforces Antiwire firewall rules and DNS filtering."');
    ConfigureFailureRestart;
  end;
end;

(* Points {app}\current at this version's tree.

  The Start Menu shortcut and the uninstall icon go through this junction instead of naming a
  version, because a self-update installs a new tree, repoints the junction, and later deletes
  the old tree. `rmdir` on a junction removes only the link, never the tree behind it. *)
procedure PointCurrentAtThisVersion;
var
  Link: String;
  ResultCode: Integer;
begin
  Link := ExpandConstant('{app}\current');
  if DirExists(Link) then
    Exec(ExpandConstant('{cmd}'), '/c rmdir "' + Link + '"', '', SW_HIDE,
         ewWaitUntilTerminated, ResultCode);
  if not Exec(ExpandConstant('{cmd}'),
              '/c mklink /J "' + Link + '" "' + ExpandConstant('{app}\versions\{#AppVersion}') + '"',
              '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
  Log('mklink /J ' + Link + ' -> ' + IntToStr(ResultCode));
  if ResultCode <> 0 then
    SuppressibleMsgBox('Setup could not create ' + Link + '. The Antiwire Start Menu ' +
                       'shortcut will not work until this installer is run again.',
                       mbError, MB_OK, IDOK);
end;

{ Puts the previous daemon back and starts it, when Setup stopped it and did not get as far as
  running the new one. }
procedure RestoreDaemonService;
begin
  ReleaseUpdateLock;
  if LiveDaemonAside then
  begin
    DeleteFile(LiveDaemon);
    if not RenameFile(LiveDaemon + '.old', LiveDaemon) then
      Log('could not put the previous daemon back from ' + LiveDaemon + '.old');
  end;
  LiveDaemonAside := False;
  if DaemonStopped then
    Sc('start {#ServiceName}');
  DaemonStopped := False;
end;

function Confirmed(const Question: String): Boolean;
begin
  Result := SuppressibleMsgBox(Question, mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Daemon: String;
  State, Code: Integer;
begin
  Result := '';
  NeedsRestart := False;

  { The daemon being installed does this, as older ones cannot. }
  ExtractTemporaryFile('{#DaemonExe}');
  Daemon := ExpandConstant('{tmp}\{#DaemonExe}');
  State := Sc('interrogate {#ServiceName}');
  Code := PrepareInstall(Daemon, '');
  if (Code = UPDATE_INTERRUPTED) and
     Confirmed('An Antiwire update is not finished yet. The {#ServiceDisplay} service finishes or ' +
               'undoes it when it starts, so it is better to wait a minute and run Setup again.' + #13#10 + #13#10 +
               'Replace it with this version anyway? Do so only if the service no longer starts.') then
    Code := PrepareInstall(Daemon, ' --replace-interrupted-update');
  DaemonStopped := (Code <> UPDATE_RUNNING) and (Code <> UPDATE_INTERRUPTED) and
                   (State <> ERROR_SERVICE_DOES_NOT_EXIST) and (State <> ERROR_SERVICE_NOT_ACTIVE);
  if (Code = DNS_NOT_RESTORED) and
     Confirmed('The {#ServiceDisplay} service stopped, but this computer''s DNS settings could not ' +
               'be confirmed as restored.' + #13#10 + #13#10 +
               'Install this version anyway? It restores them when it starts.') then
    Code := 0;
  if (Code = 0) and not HoldUpdateLock then
    Code := UPDATE_RUNNING;

  case Code of
    0:
      begin
        { Here and not later, because Setup looks for files in use next. }
        CloseClients;
        Exit;
      end;
    UPDATE_RUNNING:
      Result := 'Antiwire is installing an update. Run Setup again when it has finished.';
    UPDATE_INTERRUPTED:
      Result := 'An Antiwire update is not finished yet. Run Setup again in a minute.';
    DNS_NOT_RESTORED:
      Result := 'DNS recovery could not be confirmed. Run Setup again after it completes.';
    BACKUP_NOT_KEPT:
      Result := 'A database backup that an update left could not be moved to a safe place. ' +
                'See update.log in ' + ExpandConstant(DataDir) + ', then run Setup again.';
  else
    Result := 'The {#ServiceDisplay} service could not be stopped. Stop it manually and ' +
              'run Setup again.';
  end;
  RestoreDaemonService;
end;

{ Also runs when the install was cancelled, or failed after PrepareToInstall. }
procedure DeinitializeSetup;
begin
  RestoreDaemonService;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then
    Exit;

  SecureDataDir;
  { Before the service starts: the daemon grants this group read on ipc.token. }
  SetUpClientGroup;

  { Before the state file and the junction, so that they name the previous version for as long
    as the service runs it. }
  if not RegisterDaemonService then
  begin
    SuppressibleMsgBox('The {#ServiceDisplay} service could not be registered. ' +
                       'Antiwire will not enforce any rules until it is.',
                       mbError, MB_OK, IDOK);
    Exit;
  end;

  { Replaces whatever the updater recorded, so an update this install interrupted is not
    resumed. The updater reads `current` from it. }
  if not SaveStringToFile(ExpandConstant(DataDir + '\install-state.json'),
                          '{"current":"{#AppVersion}","pending":null,"last_error":null}',
                          False) then
    SuppressibleMsgBox('Setup could not write the Antiwire update state file. Antiwire will ' +
                       'not be able to install updates until this installer is run again.',
                       mbError, MB_OK, IDOK);

  PointCurrentAtThisVersion;

  { Written after `sc create`, which is what creates the key this value lives under. }
  if not RegWriteDWordValue(HKEY_LOCAL_MACHINE,
                            'SYSTEM\CurrentControlSet\Services\{#ServiceName}',
                            'PreshutdownTimeout', PreshutdownTimeoutMs) then
    Log('could not pin PreshutdownTimeout; the machine default applies');

  ReleaseUpdateLock;
  DaemonStopped := False;
  LiveDaemonAside := False;
  Sc('start {#ServiceName}');
  if not WaitForSc('interrogate', 0, StartTimeoutMs) then
    SuppressibleMsgBox('The {#ServiceDisplay} service did not reach the running state. ' +
                       'Check the Windows event log, then start it from Services.',
                       mbError, MB_OK, IDOK);
end;

{ As PrepareInstall, with whichever installed daemon runs. With none, only the service is
  stopped: refusing would leave a damaged install that cannot be removed. Exit code 2 is a
  daemon too old to know the option, and a negative one is Windows failing to run the file. }
function PrepareUninstall: Integer;
begin
  Result := PrepareInstall(LiveDaemon, ' --replace-interrupted-update');
  if (Result < 0) or (Result = 2) then
    Result := PrepareInstall(ExpandConstant('{app}\current\daemon\{#DaemonExe}'),
                             ' --replace-interrupted-update');
  if (Result < 0) or (Result = 2) then
  begin
    Result := 0;
    if (Sc('stop {#ServiceName}') <> ERROR_SERVICE_DOES_NOT_EXIST) and
       not WaitForSc('interrogate', ERROR_SERVICE_NOT_ACTIVE, StopTimeoutMs) then
      Result := NOT_STOPPED;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
  Reason: String;
begin
  { usUninstall runs before any files are removed, so the daemon gets its full teardown
    window with its own executable still on disk. }
  if CurUninstallStep <> usUninstall then
    Exit;

  Code := PrepareUninstall;
  if (Code = 0) and not HoldUpdateLock then
    Code := UPDATE_RUNNING;
  if Code <> 0 then
  begin
    Reason := 'The service did not stop. Uninstall cancelled so DNS recovery remains available.';
    if Code = UPDATE_RUNNING then
      Reason := 'Antiwire is installing an update. Uninstall it when that has finished.';
    if Code = DNS_NOT_RESTORED then
      Reason := 'DNS recovery could not be confirmed. Uninstall cancelled. Retry after recovery completes.';
    if Code = BACKUP_NOT_KEPT then
      Reason := 'A database backup that an update left could not be moved to a safe place. Uninstall ' +
                'cancelled. See update.log in ' + ExpandConstant(DataDir) + '.';
    SuppressibleMsgBox(Reason, mbError, MB_OK, IDOK);
    Abort;
  end;
  DeleteDaemonService;
  CloseClients;
end;
