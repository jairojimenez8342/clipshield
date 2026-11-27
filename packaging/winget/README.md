# WinGet Manifest Templates (`v1.6.0`)

Before submitting to `microsoft/winget-pkgs`:

1. Create GitHub Release tag `v1.0.0` and upload `ClipShield-1.0.0-win-x64-portable.zip` and `SHA256SUMS.txt` produced by `scripts\package_release.ps1`.
2. Replace `__RELEASE_ZIP_URL__` in `ClipShield.ClipShield.installer.yaml` with the exact GitHub Release download URL:
   `https://github.com/jairojimenez8342/clipshield/releases/download/v1.0.0/ClipShield-1.0.0-win-x64-portable.zip`
3. Replace `__RELEASE_ZIP_SHA256__` with the uppercase or lowercase 64-character SHA-256 hash recorded in `dist\SHA256SUMS.txt`.
4. Validate locally on Windows 11 before opening the PR:
   ```powershell
   winget validate --manifest .\packaging\winget\
   ```
