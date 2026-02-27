# PasswApp

ASP.NET Core application with a React frontend that:
- accepts multiple files and whole folders,
- packages them into a single ZIP in the browser,
- encrypts that ZIP in the browser using a user-provided password,
- uploads only encrypted `.enczip` archives to the server,
- lists stored archives,
- downloads encrypted archives and decrypts them in the browser back to `.zip` using a user-provided password.

## Run

```powershell
dotnet run
```

Open the app URL shown in the terminal (typically `https://localhost:5001` in development).

## Login Protection

- Application access now requires login.
- Default credentials are `admin` / `admin`.
- Credentials are configurable in `appsettings.json` under:
  - `Authentication:Username`
  - `Authentication:Password`

## Storage Location

Configured in `appsettings.json`:
- `ArchiveStorage:StoragePath` -> fixed server folder (`C:\\PasswUploadedArchives`)

## Password Handling

- Upload flow prompts the user for a password and encrypts in-browser.
- Download flow prompts for a password and decrypts in-browser.
- Password is never sent to any backend endpoint.
- If the wrong password is entered for download, decryption fails in the browser.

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
