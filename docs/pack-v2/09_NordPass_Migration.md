# 09 — Migrating from NordPass

The goal is to replace NordPass completely, so you are not left maintaining two password managers. The work is an import, a reconciliation you can trust, a second registration of every passkey, and the safe destruction of the plaintext export.

This file is new in version 2 and is work order W3-10. It runs after milestone M2, under the real-secrets rule in `05_Implementation.md` section 5.

## 1. What NordPass will and will not give you

| Fact | Status |
| --- | --- |
| Export is a CSV file, made from Settings, Import and Export, Export, after entering the Master Password | Confirmed in NordPass's own help page on 2026-12-04 |
| Export works from the desktop app and the web vault | Confirmed in the same page |
| Passkeys cannot be exported to another password manager | Confirmed in NordPass's help pages on 2026-12-04 |
| CSV columns are `name`, `url`, `username`, `password`, `note`, `cardholdername`, `cardnumber`, `cvc`, `expirydate`, `folder` | From a third-party migration guide. Not confirmed by NordPass |
| File attachments, password history and sharing settings are not in the CSV | From the same third-party guide. Not confirmed by NordPass |
| Whether one-time-code seeds are in the CSV | Unknown. Neither source says |

Before touching the real vault, export a NordPass account that holds only synthetic entries of every type you use. That settles the last three rows.

## 2. Procedure

### Step 1. Inventory

- Count the items in NordPass by type: logins, notes, cards, personal information, passkeys, files.
- List every site where the login is a passkey, and every site where NordPass holds the one-time-code seed.
- List the devices and browsers where NordPass is the autofill provider.

### Step 2. Prepare a safe place for the export

- Create an encrypted disk image or volume that exists only for this migration.
- Keep it out of every synced folder, backup set and cloud drive.
- Turn off clipboard history tools for the session.

### Step 3. Export and import

1. Export from the NordPass desktop app straight into the encrypted volume.
2. Import into a staging vault in RightPass, not into the personal vault.
3. Download file attachments from NordPass one by one into the same volume, and attach them in RightPass.
4. Move one-time-code seeds. If the export lacks them, re-enroll two-factor on each site, or scan each seed again where the site allows.

### Step 4. Reconcile

The importer writes a reconciliation report. Nothing is dropped silently.

| Check | Rule |
| --- | --- |
| Totals | Items imported plus items rejected equals rows exported, per type |
| Rejected rows | Each is listed with its reason and its NordPass name |
| Duplicates | Exact duplicates merge. Near-duplicates, such as the same site and username with different passwords, are kept side by side for you to choose |
| URLs | Each URL is reduced to an exact HTTPS origin. A row with no URL, a non-HTTPS URL or several sites in one entry is flagged for review, never guessed |
| Folders | Each NordPass folder becomes a tag or a vault, by your choice, and the mapping is recorded |
| Notes and cards | Imported as their own item types, with the card security code marked as never available to agents |
| Passkeys | Every passkey site from step 1 appears in the report as "register again" |

### Step 5. Register passkeys again

For each passkey site: sign in with the NordPass passkey, add a new passkey held by RightPass, sign out, sign in with the new one, then remove the NordPass passkey from the site. Do the sites that offer no other recovery method first, while NordPass still works.

### Step 6. Run both for a while

- Make RightPass the autofill provider on one device first.
- Keep NordPass installed and read-only in practice. Save new logins in RightPass only.
- Each time you fall back to NordPass, record why. Each reason is a defect or a missed item.

### Step 7. Cut over

Cut over only when all of these hold:

- The reconciliation report has no open row.
- Every passkey site has a working RightPass passkey.
- A restore drill has passed on a clean device, using only the Emergency Kit.
- You have gone a period you chose in advance, two to four weeks is typical, without opening NordPass.
- The reviews required by decision D15 are done.

Then switch the autofill provider on every remaining device and browser.

### Step 8. Destroy the plaintext

- Delete the encrypted volume that held the export. Destroying the volume and its key is more reliable than deleting a file, because solid-state drives and snapshotting file systems can keep deleted file contents.
- Check the places a copy can hide: the downloads folder, the trash, recent-files lists, backup snapshots, cloud sync folders, and the browser's download history.
- Clear the clipboard.

### Step 9. Retire NordPass

- Remove the NordPass extension and app from each device.
- Export nothing further. Delete the vault contents and then the NordPass account, after one last check of the reconciliation report.
- Rotate the passwords of your highest-risk accounts. They sat in a plaintext file during the migration.

## 3. If something goes wrong

- Until step 9, NordPass is intact and remains the fallback.
- A failed import is repeated from a fresh export. Never hand-edit the CSV outside the encrypted volume.
- If the export file may have leaked, treat every password in it as exposed and rotate, starting with email, banking and anything that can reset other accounts.

## 4. Acceptance

| Test | Required result |
| --- | --- |
| Synthetic NordPass export with every item type | Report totals match. Every unsupported field is listed |
| Duplicate and near-duplicate rows | Exact duplicates merged, near-duplicates preserved |
| Rows with no URL, an HTTP URL or several URLs | Flagged, never auto-matched |
| A passkey-only account | Reported as "register again", with no claim that it migrated |
| Interrupted import | Safe to run again. No partial item and no duplicate from the second run |
| After cut-over | No plaintext export on disk, in backups or in sync folders. NordPass is no longer an autofill provider on any device |

## References

- NordPass: [how to export](https://support.nordpass.com/hc/en-us/articles/360007646477-How-to-export-passwords-from-NordPass).
- A third-party description of the CSV columns: [migrating from NordPass to KeePass](https://www.panicvault.org/keepass/migrate-from-nordpass/).
