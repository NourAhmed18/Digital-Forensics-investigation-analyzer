rule Persistence_RunKey_Script : persistence windows {
 meta:
  description = "Run key evidence with script interpreter and user-writable path"
  severity = "medium"
  confidence = "medium"
  version = "1.0"
 strings:
  $key = "CurrentVersion\\Run" ascii wide nocase
  $exec1 = "powershell" ascii wide nocase
  $exec2 = "wscript.exe" ascii wide nocase
  $path1 = "AppData" ascii wide nocase
  $path2 = "%TEMP%" ascii wide nocase
 condition:
  filesize < 20MB and $key and any of ($exec*) and any of ($path*)
}
rule Persistence_Startup_Script : persistence windows {
 meta:
  description = "Startup folder reference paired with script interpreter and temporary path"
  severity = "medium"
  confidence = "medium"
  version = "1.0"
 strings:
  $startup = "Start Menu\\Programs\\Startup" ascii wide nocase
  $exec1 = "wscript.exe" ascii wide nocase
  $exec2 = "powershell" ascii wide nocase
  $path1 = "AppData" ascii wide nocase
  $path2 = "%TEMP%" ascii wide nocase
 condition:
  filesize < 20MB and $startup and any of ($exec*) and any of ($path*)
}
