rule Webshell_PHP_Request_Execution : webshell php {
 meta:
  description = "PHP marker with request input and command execution indicators"
  severity = "high"
  confidence = "medium"
  version = "1.0"
 strings:
  $php = "<?php" ascii nocase
  $input1 = "$_POST" ascii
  $input2 = "$_REQUEST" ascii
  $input3 = "$_GET" ascii
  $exec1 = /\bsystem\s*\(/ ascii nocase
  $exec2 = /\bshell_exec\s*\(/ ascii nocase
  $exec3 = /\bpassthru\s*\(/ ascii nocase
 condition:
  filesize < 2MB and $php and any of ($input*) and any of ($exec*)
}
rule Webshell_ASPX_Process_Indicators : webshell aspx {
 meta:
  description = "ASP.NET page marker with request and process execution indicators"
  severity = "high"
  confidence = "medium"
  version = "1.0"
 strings:
  $page = "<%@ Page" ascii wide nocase
  $request = "Request[" ascii wide nocase
  $process1 = "System.Diagnostics.Process" ascii wide nocase
  $process2 = "ProcessStartInfo" ascii wide nocase
  $redirect = "RedirectStandardOutput" ascii wide nocase
 condition:
  filesize < 2MB and $page and $request and any of ($process*) and $redirect
}
