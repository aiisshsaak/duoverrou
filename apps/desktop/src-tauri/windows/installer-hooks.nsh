; DuoVerrou installer hooks (Tauri NSIS).
;
; 1. The bundled Syncthing keeps running in the background while device sync
;    is on, which locks $INSTDIR\syncthing.exe. These hooks stop *only
;    DuoVerrou's own* Syncthing (matched by its full path inside the install
;    folder, never a Syncthing the user installed separately), and bring
;    device sync back after an update.
; 2. An older copy installed "for this user only" (earlier builds) is removed,
;    so two different DuoVerrou versions can never run side by side on the
;    same vault (audit N-05). Vaults are kept.
; 3. Uninstalling never deletes vaults or backups, even if the generic
;    "delete application data" box is ticked (audit N-06).

!define DV_RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define DV_RUN_VALUE "DuoVerrou Sync"
!define DV_UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCTNAME}"

!macro DV_STOP_BUNDLED_SYNCTHING
  DetailPrint "Stopping DuoVerrou device sync..."
  ; The install folder is passed through an environment variable rather than
  ; pasted into the PowerShell command, so no folder name (quotes, $, ...)
  ; can change the command (audit N-11). Win32_Process works across
  ; 32/64-bit; monitor and worker are both stopped, twice in case the monitor
  ; restarts its worker.
  System::Call 'Kernel32::SetEnvironmentVariable(t "DV_SYNCTHING_EXE", t "$INSTDIR\syncthing.exe")i'
  nsExec::Exec `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "1..2 | ForEach-Object { Get-CimInstance Win32_Process | Where-Object { $$_.Name -eq 'syncthing.exe' -and $$_.ExecutablePath -eq $$env:DV_SYNCTHING_EXE } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }; Start-Sleep -Milliseconds 700 }"`
  Pop $0
!macroend

!macro DV_REMOVE_OLD_PER_USER_COPY
  ; Only relevant to this per-machine installer: a per-user copy lives under
  ; HKCU with its own uninstaller.
  ReadRegStr $R7 HKCU "${DV_UNINST_KEY}" "UninstallString"
  ReadRegStr $R8 HKCU "${DV_UNINST_KEY}" "InstallLocation"
  ${If} $R7 != ""
  ${AndIf} $R8 != ""
    ; Strip the quotes the registry values carry.
    StrCpy $R9 $R8 1
    ${If} $R9 == '"'
      StrCpy $R8 $R8 "" 1
      StrCpy $R8 $R8 -1
    ${EndIf}
    ${If} $R8 != $INSTDIR
    ${AndIf} ${FileExists} "$R8\uninstall.exe"
      DetailPrint "Removing an older DuoVerrou installed for this user only ($R8). Your vaults are kept."
      ; /S: silent, so its "delete application data" box stays unticked.
      ; _?= makes it run in place and wait.
      ExecWait '"$R8\uninstall.exe" /S _?=$R8' $0
      Delete "$R8\uninstall.exe"
      RMDir "$R8"
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro DV_STOP_BUNDLED_SYNCTHING
  !insertmacro DV_REMOVE_OLD_PER_USER_COPY
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Device sync was on: point the sign-in entry at DuoVerrou's verified start
  ; (older versions launched syncthing.exe directly) and restart sync now,
  ; as the signed-in user rather than as administrator.
  ReadRegStr $0 HKCU "${DV_RUN_KEY}" "${DV_RUN_VALUE}"
  ${If} $0 != ""
    ReadEnvStr $1 APPDATA
    StrCpy $1 "$1\${BUNDLEID}"
    WriteRegStr HKCU "${DV_RUN_KEY}" "${DV_RUN_VALUE}" '"$INSTDIR\${MAINBINARYNAME}.exe" --start-sync "$1"'
    DetailPrint "Restarting DuoVerrou device sync..."
    nsis_tauri_utils::RunAsUser "$INSTDIR\${MAINBINARYNAME}.exe" '--start-sync "$1"'
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro DV_STOP_BUNDLED_SYNCTHING
  ; Never wipe the data folder: it holds every vault, the synced backups and
  ; the kept-aside copies. A password manager's uninstaller must not destroy
  ; the only copy of someone's passwords because of a generic checkbox.
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    StrCpy $DeleteAppDataCheckboxState 0
    ReadEnvStr $1 APPDATA
    MessageBox MB_ICONINFORMATION|MB_OK "DuoVerrou never deletes your vaults when it is uninstalled.$\r$\n$\r$\nYour vaults and backups were kept in:$\r$\n$1\${BUNDLEID}$\r$\n$\r$\nDelete that folder yourself only if you are sure you no longer need any of them." /SD IDOK
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; Real uninstall (not an update): remove the sign-in entry so Windows does
  ; not try to start a program that no longer exists.
  ${If} $UpdateMode <> 1
    DeleteRegValue HKCU "${DV_RUN_KEY}" "${DV_RUN_VALUE}"
  ${EndIf}
!macroend
