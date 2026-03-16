# PasswApp

ASP.NET Core application with a React frontend that behaves like an encrypted notes app:
- users edit note text directly in the browser,
- each saved archive must contain a required `note.txt`,
- users can attach additional files or whole folders to each note archive,
- the full zip payload is encrypted in the browser before upload,
- archives are decrypted in the browser when opened.

No plaintext note content or encryption password is sent to the backend.

## Run

```powershell
dotnet run
```

Open the app URL shown in the terminal (typically `https://localhost:5001` in development).

## Login Protection

- Application access requires login.
- Default credentials are `admin` / `admin`.
- Credentials are configurable in `appsettings.json` under:
  - `Authentication:Username`
  - `Authentication:Password`
- Session expires after 8 hours (sliding expiration).
- Cookie-based authentication (`PasswApp.Auth`, `HttpOnly`, `Secure`, `SameSite=Lax`).

## Storage Location

Configured in `appsettings.json`:
- `ArchiveStorage:StoragePath` -> fixed server folder (`C:\\PasswUploadedArchives`)

## Features

### Notes Workflow

- Use a required **Master Password** for all note archives.
- The master password is persisted in browser local storage after it is saved in Settings.
- Open an archive to decrypt it in-browser and load:
  - `note.txt` into the note editor
  - all other zip entries as attachments
- Edit note text, add/remove attachments, and save an encrypted `.enczip`.
- Saving an existing note overwrites the archive in place (no duplicate copies).
- You can export the currently opened note as a decrypted `.zip`.

### Auto-Save on Navigation

- Switching between notes or creating a new note automatically saves the current note first.
- If auto-save fails (e.g. no password set), the navigation is cancelled and an error is shown.
- The user is never silently left with unsaved changes when switching context.

### Settings Page

- Master password management lives on a dedicated Settings page (accessed from sidebar footer).
- Opening Settings auto-saves the current note first when a master password is already available.
- Settings page includes:
  - Master password input
  - "Update Password" button (writes the password to `localStorage`)
  - "Delete Stored Password" button (removes the persisted master password)
  - "Save and Return" button (persists the password, closes Settings, and reloads the current note if one is open)

### Password Model

- The master password is the only password used to encrypt and decrypt note archives.
- A non-empty master password is required before notes can be opened or saved.
- If no master password is available, save/open operations are blocked with a descriptive error and Settings is shown until one is saved.
- Updating the master password re-encrypts the currently opened note with the new password and reloads it when Settings is closed.

### Attachments

- Add individual files or entire folders as attachments to a note.
- Folder contents are zipped into a single `.zip` attachment preserving relative paths.
- Attachments are stored inside the encrypted archive alongside `note.txt`.
- Individual attachments can be downloaded or removed.
- Attachment badge count shown on the toolbar button.

### Archive Management

- Sidebar lists all stored archives sorted by last modified date (newest first).
- Each archive shows file size and upload timestamp.
- Archives can be downloaded in encrypted form (`.enczip`) directly from the sidebar.
- Archives can be deleted with a confirmation prompt.
- Archive list can be manually refreshed.

### Responsive Layout

- Collapsible sidebar for mobile viewports (auto-collapses at 768px width).
- Sidebar backdrop overlay on mobile when open.
- Mobile-friendly toolbar with hamburger menu toggle.

### Error Handling

- Red status bar for errors, normal status bar for success messages.
- Descriptive error messages for common failures (no password, decryption failure, invalid archive format, network errors).
- Archives that fail validation (missing `note.txt`) are flagged inline in the sidebar.

## Archive Format Requirement

- A valid note archive must contain `note.txt` at the zip root.
- Archives that decrypt successfully but do not contain `note.txt` are treated as invalid.
- Backward compatibility with older archive formats is intentionally not provided.

## API

- `POST /api/auth/login` (JSON body: `username`, `password`) starts authenticated session.
- `POST /api/auth/logout` ends authenticated session.
- `GET /api/auth/status` returns current authentication status.
- `POST /api/archives/upload` (multipart/form-data, field: `file`) stores encrypted file as-is. Overwrites if a file with the same name exists.
- `GET /api/archives` lists stored `.enczip` archives.
- `GET /api/archives/{archiveName}/download` returns encrypted `.enczip` bytes.
- `DELETE /api/archives/{archiveName}` deletes an archive permanently.

## Encryption Format

Uploaded encrypted file format:
- magic header: `ENCZIP01` (8 bytes)
- salt: 16 bytes
- nonce: 12 bytes
- tag: 16 bytes
- ciphertext: remaining bytes

Algorithm:
- PBKDF2-SHA256 (210,000 iterations) -> 256-bit key
- AES-256-GCM


## Security Headers

- **Content-Security-Policy (CSP)**: Exfiltration of data is mitigated by strict `connect-src` policies, preventing injected scripts from data to unauthorized third-party domains.
- **X-Frame-Options (`DENY`)**: Completely protects the application against clickjacking by refusing to render the application within an iframe on another site.
- **X-Content-Type-Options (`nosniff`)**: Prevents MIME-type sniffing attacks.
- **Referrer-Policy**: Ensures safe handling of referrer information.

## Considerations

- **Single-user design** -- the app is designed for a single user with one set of login credentials. There is no multi-user or role-based access control.
- **No server-side encryption** -- the backend stores encrypted blobs as opaque files. It has no knowledge of note contents or encryption keys. A compromised server yields only ciphertext.
- **Password stored in localStorage** -- the persisted browser copy of the master password is stored in plaintext in `localStorage`. Anyone with access to the browser or its dev tools can read it.
- **No password recovery** -- if the master password is lost, the corresponding archives cannot be decrypted. There is no recovery mechanism.
- **Upload size limit** -- the server allows uploads up to 1 GB (`MultipartBodyLengthLimit`).
- **No CSRF protection** -- anti-forgery is disabled on mutating endpoints (`DisableAntiforgery()`). The app relies on `SameSite=Lax` cookies for CSRF mitigation.

## Limitations

- **No search** -- there is no way to search note contents or archive names from the UI.
- **No note versioning** -- saving overwrites the previous version with no history or undo.
- **No multi-device sync** -- notes are stored on a single server filesystem with no replication or sync protocol.
- **No password strength validation** -- any non-empty string is accepted as the master password.
- **Plaintext note editor** -- the editor is a plain `<textarea>` with no rich text, markdown preview, or syntax highlighting.
- **No offline support** -- the app requires a network connection to the backend for all operations (list, open, save, delete).
- **Single-file frontend** -- the entire React UI is in `wwwroot/index.html` with no build step, bundling, or component splitting.
- **Client-only encryption** -- encryption relies entirely on the Web Crypto API in the user's browser. There is no server-side validation that uploaded data is actually encrypted.
