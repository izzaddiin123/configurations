# CTF LAB ONLY. Run on a disposable Windows Domain Controller as Domain Admin.
#   .\ldap_nullsession_ctf.ps1 setup
#   .\ldap_nullsession_ctf.ps1 cleanup
param([Parameter(Mandatory)][ValidateSet('setup','cleanup')]$Action)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$flag   = 'ARM{70u_4R3_G01NG_S0_F4R}'
$domain = (Get-ADDomain).DistinguishedName
$ou     = "OU=CTF,$domain"
$ds     = "CN=Directory Service,CN=Windows NT,CN=Services," + (Get-ADRootDSE).configurationNamingContext
$backup = "$env:ProgramData\ctf_ldap_dsheuristics.txt"
$old    = (Get-ADObject $ds -Properties dSHeuristics).dSHeuristics

if ($Action -eq 'setup') {
    if (-not (Test-Path $backup)) { Set-Content $backup "$old" }
    # 7th character = 2 allows anonymous LDAP operations
    $chars = "$old".PadRight(7, '0').ToCharArray()
    $chars[6] = '2'
    Set-ADObject $ds -Replace @{ dSHeuristics = -join $chars }

    New-ADOrganizationalUnit -Name CTF -Path $domain -ProtectedFromAccidentalDeletion $false
    New-ADUser -Name svc_backup -Path $ou -Description $flag
    dsacls $domain /G 'ANONYMOUS LOGON:LC' | Out-Null
    dsacls $ou /I:T /G 'ANONYMOUS LOGON:GR' | Out-Null
} else {
    dsacls $domain /R 'ANONYMOUS LOGON' | Out-Null
    Remove-ADObject $ou -Recursive -Confirm:$false
    if (Test-Path $backup) {
        $value = Get-Content $backup
        if ($value) { Set-ADObject $ds -Replace @{ dSHeuristics = $value } }
        else { Set-ADObject $ds -Clear dSHeuristics }
        Remove-Item $backup
    }
}
Write-Host "[+] $Action complete"
