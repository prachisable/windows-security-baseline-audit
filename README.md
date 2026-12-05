# Windows Security Baseline Audit

A beginner-friendly, read-only PowerShell audit of selected Windows security settings. It records findings as `PASS`, `WARNING`, or `ERROR` and exports them to `security_report.csv`.

## Checks
1. Windows Firewall — Domain, Private, and Public profiles.
2. Microsoft Defender — antivirus and real-time protection status.
3. Windows Update — whether the update service is disabled.
4. User Account Control (UAC) — `EnableLUA` registry setting.
5. Remote Desktop — whether incoming RDP connections are allowed by the registry setting.
6. Built-in Guest account — whether the account is enabled.

## Requirements
- Windows 10 or Windows 11
- Windows PowerShell 5.1 or later
- Administrator PowerShell recommended for the most complete results
- No third-party software required

Some checks may be unavailable on certain Windows editions or managed devices. Review `ERROR` results rather than assuming they prove a security problem.

## Run the audit
1. Extract or download this repository.
2. Open PowerShell (Administrator recommended).
3. Change to the project folder, for example:

   ```powershell
   cd "$HOME\Desktop\windows-security-baseline-audit"
   ```

4. Allow scripts for this PowerShell process only:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   ```

5. Run:

   ```powershell
   .\security_audit.ps1
   ```

The script creates `security_report.csv` in the same folder.

## Result meanings
- `PASS`: the queried setting matched the script's expected baseline.
- `WARNING`: a setting warrants review; this is not automatically proof of compromise.
- `ERROR`: the check could not be completed or information was unavailable.

Do not change settings just to obtain more PASS results. Document and investigate unexpected findings.

## Limitations and safety
- The script is read-only and does not modify firewall rules, Defender, services, UAC, Remote Desktop, or accounts.
- This is a learning exercise, not a complete security assessment or compliance certification.
- Windows Update service state alone does not prove the device is fully patched.
- Remote Desktop being enabled is not automatically a vulnerability; assess business need and compensating controls.
- Defender status may differ when another endpoint-security product manages protection.
- Review the generated CSV for private device details before sharing it publicly.

## Repository layout

```text
windows-security-baseline-audit/
├── security_audit.ps1
├── README.md
├── .gitignore
└── screenshots/
    └── README.txt
```

After you run the script, add redacted screenshots of your own results to `screenshots/`. Hide usernames, computer names, organization details, and other private information.
