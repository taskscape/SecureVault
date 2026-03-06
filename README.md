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

## Storage Location

Configured in `appsettings.json`:
- `ArchiveStorage:StoragePath` -> fixed server folder (`C:\\PasswUploadedArchives`)

## Notes Workflow

- Use **Master Password** once and optionally save it in browser local storage.
- Optionally provide a per-note password override for open/save operations.
- Open an archive to decrypt it in-browser and load:
  - `note.txt` into the note editor
  - all other zip entries as attachments
- Edit note text, add/remove attachments, and save a new encrypted `.enczip`.
- You can export the currently opened note as a decrypted `.zip`.

## Archive Format Requirement

- A valid note archive must contain `note.txt` at the zip root.
- Archives that decrypt successfully but do not contain `note.txt` are treated as invalid.
- Backward compatibility with older archive formats is intentionally not provided.

## API

- `POST /api/auth/login` (JSON body: `username`, `password`) starts authenticated session.
- `POST /api/auth/logout` ends authenticated session.
- `GET /api/auth/status` returns current authentication status.
- `POST /api/archives/upload` (multipart/form-data, field: `file`) stores encrypted file as-is.
- `GET /api/archives` lists stored `.enczip` archives.
- `GET /api/archives/{archiveName}/download` returns encrypted `.enczip` bytes.

## Encryption Format

Uploaded encrypted file format:
- magic header: `ENCZIP01` (8 bytes)
- salt: 16 bytes
- nonce: 12 bytes
- tag: 16 bytes
- ciphertext: remaining bytes

Algorithm:
- PBKDF2-SHA256 (210000 iterations) -> 256-bit key
- AES-GCM
