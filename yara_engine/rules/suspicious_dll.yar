private rule DLL_Header {
 condition:
  filesize >= 88 and uint16(0) == 0x5a4d and
  uint32(0x3c) >= 64 and uint32(0x3c) <= filesize - 24 and
  uint32(uint32(0x3c)) == 0x00004550 and
  (uint16(uint32(0x3c) + 22) & 0x2000) != 0
}
rule DLL_Process_Manipulation_Indicators : dll windows {
 meta:
  description = "DLL header and combination of process manipulation API names"
  severity = "medium"
  confidence = "medium"
  version = "1.0"
 strings:
  $a = "VirtualAllocEx" ascii wide
  $b = "WriteProcessMemory" ascii wide
  $c = "CreateRemoteThread" ascii wide
 condition:
  filesize < 50MB and DLL_Header and all of them
}
rule DLL_Dynamic_Resolution_Indicators : dll windows {
 meta:
  description = "DLL header with dynamic API resolution and process manipulation strings"
  severity = "medium"
  confidence = "low"
  version = "1.0"
 strings:
  $a = "GetProcAddress" ascii wide
  $b = "LoadLibrary" ascii wide
  $c = "WriteProcessMemory" ascii wide
 condition:
  filesize < 50MB and DLL_Header and all of them
}
