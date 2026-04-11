const { useEffect, useRef, useState } = React;

    const MAGIC = new TextEncoder().encode("ENCZIP01");
    const SALT_SIZE = 16;
    const NONCE_SIZE = 12;
    const TAG_SIZE = 16;
    const PBKDF2_ITERATIONS = 210000;
    const REQUIRED_NOTE_FILE = "note.txt";
    const MASTER_PASSWORD_KEY = "passwapp.masterPassword";

    /* ---- ICONS ---- */

    function IconMenu() {
        return <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>;
    }

    function IconPlus() {
        return <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>;
    }

    function IconKey() {
        return <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg>;
    }

    function IconPaperclip() {
        return <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg>;
    }

    function IconDownload() {
        return <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>;
    }

    function IconX() {
        return <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>;
    }

    function IconShield() {
        return <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>;
    }

    function IconLogout() {
        return <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>;
    }

    function IconRefresh() {
        return <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>;
    }

    function IconSave() {
        return <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/></svg>;
    }

    function IconExport() {
        return <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>;
    }

    function IconFile() {
        return <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>;
    }

    function IconFolder() {
        return <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>;
    }

    function IconTrash() {
        return <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>;
    }

    function IconSettings() {
        return <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>;
    }

    function IconArrowLeft() {
        return <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg>;
    }

    /* ---- UTILITY FUNCTIONS (unchanged) ---- */

    function formatSize(bytes) {
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    }

    function formatDate(isoString) {
        return new Date(isoString).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
    }

    function concatArrays(chunks) {
        const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
        const output = new Uint8Array(totalLength);
        let offset = 0;

        for (const chunk of chunks) {
            output.set(chunk, offset);
            offset += chunk.length;
        }

        return output;
    }

    function triggerDownload(blob, fileName) {
        const anchor = document.createElement("a");
        const objectUrl = URL.createObjectURL(blob);
        anchor.href = objectUrl;
        anchor.download = fileName;
        anchor.click();
        URL.revokeObjectURL(objectUrl);
    }

    function createId(prefix) {
        if (crypto.randomUUID) {
            return crypto.randomUUID();
        }

        return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    }

    function buildDefaultArchiveName() {
        return `note-${new Date().toISOString().replace(/[.:]/g, "-")}.enczip`;
    }

    function sanitizeArchiveName(inputValue) {
        const raw = (inputValue ?? "").trim();
        const safe = raw
            .replace(/[\\/:"*?<>|]+/g, "-")
            .replace(/\s+/g, "-")
            .replace(/^-+/, "")
            .replace(/-+$/, "");

        const stem = safe || `note-${Date.now()}`;
        return stem.toLowerCase().endsWith(".enczip")
            ? stem
            : `${stem}.enczip`;
    }

    function normalizeArchivePath(pathValue) {
        const normalized = (pathValue ?? "")
            .replace(/\\/g, "/")
            .replace(/^\/+/, "");

        const safeSegments = normalized
            .split("/")
            .filter((segment) => segment && segment !== "." && segment !== "..");

        return safeSegments.join("/");
    }

    function createArchiveEntries(fileList) {
        return Array.from(fileList ?? [])
            .map((file) => {
                const preferredPath = file.webkitRelativePath || file.name;
                const archivePath = normalizeArchivePath(preferredPath);
                return archivePath
                    ? { file, archivePath }
                    : null;
            })
            .filter((entry) => entry !== null);
    }

    function createAttachmentFromFile(file, archivePath) {
        return {
            id: createId("file"),
            archivePath,
            size: file.size,
            file,
            bytes: null
        };
    }

    function createAttachmentFromBytes(archivePath, bytes) {
        return {
            id: createId("archive"),
            archivePath,
            size: bytes.length,
            file: null,
            bytes
        };
    }

    function mergeAttachments(currentAttachments, newAttachments) {
        const byPath = new Map();

        for (const attachment of currentAttachments) {
            byPath.set(attachment.archivePath, attachment);
        }

        for (const attachment of newAttachments) {
            byPath.set(attachment.archivePath, attachment);
        }

        return Array.from(byPath.values())
            .sort((left, right) => left.archivePath.localeCompare(right.archivePath));
    }

    async function resolveAttachmentBytes(attachment) {
        if (attachment.bytes instanceof Uint8Array) {
            return attachment.bytes;
        }

        if (attachment.file) {
            return new Uint8Array(await attachment.file.arrayBuffer());
        }

        throw new Error(`Attachment '${attachment.archivePath}' has no content.`);
    }

    async function apiFetch(resource, options = {}) {
        const response = await fetch(resource, {
            credentials: "same-origin",
            ...options
        });

        if (response.status === 401) {
            window.location.replace("/login.html");
            throw new Error("Authentication required.");
        }

        return response;
    }

    async function deriveKey(password, salt, usages) {
        const material = await crypto.subtle.importKey(
            "raw",
            new TextEncoder().encode(password),
            "PBKDF2",
            false,
            ["deriveKey"]
        );

        return crypto.subtle.deriveKey(
            {
                name: "PBKDF2",
                salt,
                iterations: PBKDF2_ITERATIONS,
                hash: "SHA-256"
            },
            material,
            {
                name: "AES-GCM",
                length: 256
            },
            false,
            usages
        );
    }

    function parseEncryptedPayload(payload) {
        const minimumLength = MAGIC.length + SALT_SIZE + NONCE_SIZE + TAG_SIZE + 1;
        if (!(payload instanceof Uint8Array) || payload.length < minimumLength) {
            throw new Error("Archive is invalid.");
        }

        for (let i = 0; i < MAGIC.length; i += 1) {
            if (payload[i] !== MAGIC[i]) {
                throw new Error("Archive header is invalid.");
            }
        }

        let offset = MAGIC.length;
        const salt = payload.slice(offset, offset + SALT_SIZE);
        offset += SALT_SIZE;

        const nonce = payload.slice(offset, offset + NONCE_SIZE);
        offset += NONCE_SIZE;

        const tag = payload.slice(offset, offset + TAG_SIZE);
        offset += TAG_SIZE;

        const cipherText = payload.slice(offset);
        return { salt, nonce, tag, cipherText };
    }

    async function createEncryptedArchive(zipBytes, password) {
        const salt = crypto.getRandomValues(new Uint8Array(SALT_SIZE));
        const nonce = crypto.getRandomValues(new Uint8Array(NONCE_SIZE));
        const key = await deriveKey(password, salt, ["encrypt"]);

        const encryptedBuffer = await crypto.subtle.encrypt(
            {
                name: "AES-GCM",
                iv: nonce,
                tagLength: TAG_SIZE * 8
            },
            key,
            zipBytes
        );

        const encryptedBytes = new Uint8Array(encryptedBuffer);
        const tag = encryptedBytes.slice(encryptedBytes.length - TAG_SIZE);
        const ciphertext = encryptedBytes.slice(0, encryptedBytes.length - TAG_SIZE);

        return concatArrays([MAGIC, salt, nonce, tag, ciphertext]);
    }

    async function decryptArchive(encryptedPayload, password) {
        const { salt, nonce, tag, cipherText } = parseEncryptedPayload(encryptedPayload);
        const key = await deriveKey(password, salt, ["decrypt"]);

        const encryptedWithTag = concatArrays([cipherText, tag]);
        const plainBuffer = await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: nonce,
                tagLength: TAG_SIZE * 8
            },
            key,
            encryptedWithTag
        );

        return new Uint8Array(plainBuffer);
    }

    /* ---- APP COMPONENT ---- */

    function App() {
        const [masterPassword, setMasterPassword] = useState("");
        const [settingsMasterPassword, setSettingsMasterPassword] = useState("");
        const [noteArchiveName, setNoteArchiveName] = useState(buildDefaultArchiveName());
        const [noteText, setNoteText] = useState("");
        const [attachments, setAttachments] = useState([]);
        const [archives, setArchives] = useState([]);
        const [invalidArchives, setInvalidArchives] = useState({});
        const [activeArchiveName, setActiveArchiveName] = useState("");
        const [status, setStatus] = useState("Ready.");
        const [busy, setBusy] = useState(false);
        const [noteModified, setNoteModified] = useState(false);

        /* UI-only state */
        const [sidebarOpen, setSidebarOpen] = useState(window.innerWidth > 768);
        const [showAttachments, setShowAttachments] = useState(false);
        const [showSettings, setShowSettings] = useState(false);
        const [statusError, setStatusError] = useState(false);

        const fileInputRef = useRef(null);
        const folderInputRef = useRef(null);

        useEffect(() => {
            if (folderInputRef.current) {
                folderInputRef.current.setAttribute("webkitdirectory", "");
                folderInputRef.current.setAttribute("directory", "");
            }

            const storedMasterPassword = (localStorage.getItem(MASTER_PASSWORD_KEY) ?? "").trim();
            if (storedMasterPassword) {
                setMasterPassword(storedMasterPassword);
                setSettingsMasterPassword(storedMasterPassword);
            } else {
                setShowSettings(true);
                setErrorStatus("Master password required. Open Settings and save one before opening or saving notes.");
            }

            loadArchives().catch((error) => {
                setStatus(error instanceof Error ? error.message : "Failed to load archives.");
            });
        }, []);

        function applyMasterPassword(nextPassword) {
            const resolved = String(nextPassword ?? "").trim();
            if (!resolved) {
                throw new Error("Master password is required.");
            }

            localStorage.setItem(MASTER_PASSWORD_KEY, resolved);
            setMasterPassword(resolved);
            setSettingsMasterPassword(resolved);
            return resolved;
        }

        function forgetMasterPassword() {
            localStorage.removeItem(MASTER_PASSWORD_KEY);
            setMasterPassword("");
            setSettingsMasterPassword("");
            setShowSettings(true);
            setErrorStatus("Stored master password deleted. Enter and save a new password to continue.");
        }

        function resolveMasterPasswordOrThrow(password = masterPassword) {
            const resolved = String(password ?? "").trim();
            if (!resolved) {
                throw new Error("Master password is required. Open Settings to set it.");
            }

            return resolved;
        }

        function clearAttachmentPickers() {
            if (fileInputRef.current) {
                fileInputRef.current.value = "";
            }

            if (folderInputRef.current) {
                folderInputRef.current.value = "";
            }
        }

        function setErrorStatus(message) {
            setStatus(message);
            setStatusError(true);
        }

        function setOkStatus(message) {
            setStatus(message);
            setStatusError(false);
        }

        async function openSettings() {
            if (noteModified && masterPassword.trim()) {
                setBusy(true);
                const saved = await autoSaveIfModified();
                setBusy(false);
                if (!saved) return;
            }

            setSettingsMasterPassword(masterPassword);
            setShowSettings(true);
        }

        async function autoSaveIfModified() {
            if (!noteModified) return true;

            if (!masterPassword.trim()) {
                setErrorStatus("Cannot auto-save without a master password. Open Settings and save one first.");
                return false;
            }

            setStatusError(false);

            try {
                await uploadCurrentArchive(masterPassword, "Auto-saving current note...");
                await loadArchives();
                return true;
            } catch (error) {
                setErrorStatus(error instanceof Error ? error.message : "Auto-save failed.");
                return false;
            }
        }

        async function startNewNote() {
            if (noteModified) {
                setBusy(true);
                const saved = await autoSaveIfModified();
                setBusy(false);
                if (!saved) return;
            }

            setNoteText("");
            setAttachments([]);
            setNoteArchiveName(buildDefaultArchiveName());
            setActiveArchiveName("");
            setShowAttachments(false);
            setShowSettings(false);
            setNoteModified(false);
            clearAttachmentPickers();

            if (window.innerWidth <= 768) {
                setSidebarOpen(false);
            }

            setOkStatus("Started a new note.");
        }

        async function loadArchives() {
            const response = await apiFetch("/api/archives");
            if (!response.ok) {
                throw new Error("Failed to list archives.");
            }

            const items = await response.json();
            items.sort((a, b) => new Date(b.uploadedAtUtc) - new Date(a.uploadedAtUtc));
            setArchives(items);
        }

        function addAttachmentSelection(fileList) {
            const entries = createArchiveEntries(fileList);
            if (entries.length === 0) {
                return;
            }

            let skippedRequiredNameCount = 0;
            const incomingAttachments = [];

            for (const entry of entries) {
                if (entry.archivePath.toLowerCase() === REQUIRED_NOTE_FILE) {
                    skippedRequiredNameCount += 1;
                    continue;
                }

                incomingAttachments.push(createAttachmentFromFile(entry.file, entry.archivePath));
            }

            if (incomingAttachments.length > 0) {
                setAttachments((current) => mergeAttachments(current, incomingAttachments));
                setShowAttachments(true);
                setNoteModified(true);
            }

            if (skippedRequiredNameCount > 0) {
                setStatus(`Skipped ${skippedRequiredNameCount} attachment(s) named ${REQUIRED_NOTE_FILE}. This path is reserved.`);
                return;
            }

            if (incomingAttachments.length > 0) {
                setStatus(`Added ${incomingAttachments.length} attachment(s).`);
            }
        }

        async function addFolderAsZipAttachment(fileList) {
            const entries = createArchiveEntries(fileList);
            if (entries.length === 0) {
                return;
            }

            const folderName = entries[0].archivePath.split("/")[0] || "folder";

            setBusy(true);
            setStatus("Zipping folder contents...");

            try {
                const zip = new JSZip();

                for (const entry of entries) {
                    if (entry.archivePath.toLowerCase() === REQUIRED_NOTE_FILE) {
                        continue;
                    }

                    const content = new Uint8Array(await entry.file.arrayBuffer());
                    zip.file(entry.archivePath, content);
                }

                if (Object.keys(zip.files).length === 0) {
                    setStatus("Folder contained no usable files.");
                    return;
                }

                const zipBytes = await zip.generateAsync({
                    type: "uint8array",
                    compression: "DEFLATE",
                    compressionOptions: { level: 6 }
                });

                const archivePath = `${folderName}.zip`;
                const attachment = createAttachmentFromBytes(archivePath, zipBytes);

                setAttachments((current) => mergeAttachments(current, [attachment]));
                setShowAttachments(true);
                setNoteModified(true);
                setStatus(`Added folder '${folderName}' as ${formatSize(zipBytes.length)} zip attachment.`);
            } catch (error) {
                setStatus(error instanceof Error ? error.message : "Failed to zip folder.");
            } finally {
                setBusy(false);
            }
        }

        function removeAttachment(archivePath) {
            setAttachments((current) => current.filter((attachment) => attachment.archivePath !== archivePath));
            setNoteModified(true);
        }

        async function buildNoteZipBytes() {
            const zip = new JSZip();
            zip.file(REQUIRED_NOTE_FILE, noteText ?? "");

            for (const attachment of attachments) {
                const normalizedPath = normalizeArchivePath(attachment.archivePath);
                if (!normalizedPath || normalizedPath.toLowerCase() === REQUIRED_NOTE_FILE) {
                    continue;
                }

                const content = await resolveAttachmentBytes(attachment);
                zip.file(normalizedPath, content);
            }

            return zip.generateAsync({
                type: "uint8array",
                compression: "DEFLATE",
                compressionOptions: { level: 6 }
            });
        }

        async function uploadCurrentArchive(password, statusMessage) {
            const resolvedPassword = resolveMasterPasswordOrThrow(password);

            setStatus(statusMessage);
            const zipBytes = await buildNoteZipBytes();
            const encryptedArchive = await createEncryptedArchive(zipBytes, resolvedPassword);

            const archiveName = sanitizeArchiveName(noteArchiveName);
            const payload = new File([encryptedArchive], archiveName, { type: "application/octet-stream" });
            const formData = new FormData();
            formData.append("file", payload);

            setStatus("Uploading encrypted archive...");
            const response = await apiFetch("/api/archives/upload", {
                method: "POST",
                body: formData
            });

            if (!response.ok) {
                const errorPayload = await response.json().catch(() => ({}));
                throw new Error(errorPayload.error ?? "Upload failed.");
            }

            const savedArchive = await response.json();
            setNoteArchiveName(savedArchive.name);
            setActiveArchiveName(savedArchive.name);
            setNoteModified(false);
            return savedArchive;
        }

        async function loadArchiveIntoEditor(archiveName, password) {
            const resolvedPassword = resolveMasterPasswordOrThrow(password);
            const encodedName = encodeURIComponent(archiveName);

            setStatus("Downloading encrypted archive...");
            const response = await apiFetch(`/api/archives/${encodedName}/download`);
            if (!response.ok) {
                const errorPayload = await response.json().catch(() => ({}));
                throw new Error(errorPayload.error ?? "Download failed.");
            }

            const encryptedBytes = new Uint8Array(await response.arrayBuffer());
            let zipBytes;

            try {
                setStatus("Decrypting archive in browser...");
                zipBytes = await decryptArchive(encryptedBytes, resolvedPassword);
            } catch {
                throw new Error("Decryption failed. Password may be incorrect.");
            }

            const zip = await JSZip.loadAsync(zipBytes);
            const noteFile = zip.file(REQUIRED_NOTE_FILE);

            if (!noteFile) {
                setInvalidArchives((current) => ({
                    ...current,
                    [archiveName]: `Missing required ${REQUIRED_NOTE_FILE}`
                }));
                throw new Error(`Archive format is invalid. Required ${REQUIRED_NOTE_FILE} is missing.`);
            }

            const noteValue = await noteFile.async("string");
            const loadedAttachments = [];
            const zipEntries = Object.keys(zip.files).sort();

            for (const zipPath of zipEntries) {
                const zipEntry = zip.files[zipPath];
                if (!zipEntry || zipEntry.dir) {
                    continue;
                }

                const normalizedPath = normalizeArchivePath(zipPath);
                if (!normalizedPath || normalizedPath.toLowerCase() === REQUIRED_NOTE_FILE) {
                    continue;
                }

                const bytes = await zipEntry.async("uint8array");
                loadedAttachments.push(createAttachmentFromBytes(normalizedPath, bytes));
            }

            setNoteText(noteValue);
            setAttachments(loadedAttachments.sort((left, right) => left.archivePath.localeCompare(right.archivePath)));
            setNoteArchiveName(archiveName);
            setActiveArchiveName(archiveName);
            setShowAttachments(loadedAttachments.length > 0);

            setInvalidArchives((current) => {
                const next = { ...current };
                delete next[archiveName];
                return next;
            });

            clearAttachmentPickers();
            setNoteModified(false);
        }

        async function saveNoteArchive() {
            if (!masterPassword.trim()) {
                setErrorStatus("Master password is required. Open Settings to set it.");
                return;
            }

            setBusy(true);
            setStatusError(false);

            try {
                const savedArchive = await uploadCurrentArchive(masterPassword, "Packaging note and attachments...");
                setOkStatus(`Saved encrypted note archive '${savedArchive.name}'.`);
                await loadArchives();
            } catch (error) {
                setErrorStatus(error instanceof Error ? error.message : "Unexpected save error.");
            } finally {
                setBusy(false);
            }
        }

        async function openArchive(archiveName) {
            if (window.innerWidth <= 768) {
                setSidebarOpen(false);
            }

            if (!masterPassword.trim()) {
                setErrorStatus("Master password is required. Open Settings to set it.");
                return;
            }

            setBusy(true);

            const saved = await autoSaveIfModified();
            if (!saved) {
                setBusy(false);
                return;
            }

            try {
                await loadArchiveIntoEditor(archiveName, masterPassword);
                setShowSettings(false);
                setOkStatus(`Opened '${archiveName}'.`);
            } catch (error) {
                setErrorStatus(error instanceof Error ? error.message : "Failed to open archive.");
            } finally {
                setBusy(false);
            }
        }

        async function saveSettingsPassword(closeAfterSave) {
            setBusy(true);
            setStatusError(false);

            try {
                const previousPassword = masterPassword;
                const nextPassword = applyMasterPassword(settingsMasterPassword);
                const passwordChanged = nextPassword !== previousPassword;
                let reloadedArchiveName = activeArchiveName;

                if (activeArchiveName) {
                    if (passwordChanged) {
                        const savedArchive = await uploadCurrentArchive(nextPassword, "Re-encrypting current note with the updated master password...");
                        await loadArchives();
                        reloadedArchiveName = savedArchive.name;
                    }

                    await loadArchiveIntoEditor(reloadedArchiveName, nextPassword);
                }

                if (closeAfterSave) {
                    setShowSettings(false);
                }

                if (reloadedArchiveName) {
                    setOkStatus(`Master password saved. Reloaded '${reloadedArchiveName}'.`);
                } else {
                    setOkStatus("Master password saved in browser.");
                }
            } catch (error) {
                setErrorStatus(error instanceof Error ? error.message : "Failed to save master password.");
            } finally {
                setBusy(false);
            }
        }

        async function downloadEncryptedArchive(archiveName) {
            setBusy(true);

            try {
                const encodedName = encodeURIComponent(archiveName);
                const response = await apiFetch(`/api/archives/${encodedName}/download`);
                if (!response.ok) {
                    const errorPayload = await response.json().catch(() => ({}));
                    throw new Error(errorPayload.error ?? "Download failed.");
                }

                const payload = await response.blob();
                triggerDownload(payload, archiveName);
                setStatus(`Downloaded encrypted archive '${archiveName}'.`);
            } catch (error) {
                setStatus(error instanceof Error ? error.message : "Encrypted download failed.");
            } finally {
                setBusy(false);
            }
        }

        async function deleteArchive(archiveName) {
            if (!window.confirm(`Delete '${archiveName}'?\n\nThis cannot be undone.`)) {
                return;
            }

            setBusy(true);

            try {
                const encodedName = encodeURIComponent(archiveName);
                const response = await apiFetch(`/api/archives/${encodedName}`, { method: "DELETE" });
                if (!response.ok) {
                    const errorPayload = await response.json().catch(() => ({}));
                    throw new Error(errorPayload.error ?? "Delete failed.");
                }

                if (archiveName === activeArchiveName) {
                    setNoteText("");
                    setAttachments([]);
                    setNoteArchiveName(buildDefaultArchiveName());
                    setActiveArchiveName("");
                    setShowAttachments(false);
                    setNoteModified(false);
                    clearAttachmentPickers();
                }

                await loadArchives();
                setStatus(`Deleted '${archiveName}'.`);
            } catch (error) {
                setStatus(error instanceof Error ? error.message : "Delete failed.");
            } finally {
                setBusy(false);
            }
        }

        async function exportCurrentZip() {
            setBusy(true);

            try {
                const zipBytes = await buildNoteZipBytes();
                const zipFileName = noteArchiveName.toLowerCase().endsWith(".enczip")
                    ? `${noteArchiveName.slice(0, -7)}.zip`
                    : `${noteArchiveName}.zip`;

                triggerDownload(new Blob([zipBytes], { type: "application/zip" }), zipFileName);
                setStatus(`Exported decrypted zip '${zipFileName}'.`);
            } catch (error) {
                setStatus(error instanceof Error ? error.message : "Zip export failed.");
            } finally {
                setBusy(false);
            }
        }

        async function downloadAttachment(attachment) {
            setBusy(true);

            try {
                const bytes = await resolveAttachmentBytes(attachment);
                const downloadName = attachment.archivePath.replace(/\//g, "__");
                triggerDownload(new Blob([bytes], { type: "application/octet-stream" }), downloadName);
                setStatus(`Downloaded attachment '${attachment.archivePath}'.`);
            } catch (error) {
                setStatus(error instanceof Error ? error.message : "Attachment download failed.");
            } finally {
                setBusy(false);
            }
        }

        async function logout() {
            setBusy(true);

            try {
                await apiFetch("/api/auth/logout", { method: "POST" });
                window.location.replace("/login.html");
            } catch (error) {
                setStatus(error instanceof Error ? error.message : "Logout failed.");
            } finally {
                setBusy(false);
            }
        }

        const isMobile = typeof window !== "undefined" && window.innerWidth <= 768;

        return (
            <div className="app-layout">
                {/* Mobile sidebar backdrop */}
                {sidebarOpen && isMobile && (
                    <div className="sidebar-backdrop-active" onClick={() => setSidebarOpen(false)} />
                )}

                {/* ---- SIDEBAR ---- */}
                <aside className={`sidebar ${sidebarOpen ? "" : "collapsed"}`}>
                    <div className="sidebar-header">
                        <div className="sidebar-brand">
                            <IconShield />
                            <span>Encrypted Notes</span>
                        </div>
                        <button className="btn-new-note" onClick={startNewNote} disabled={busy}>
                            <IconPlus /> New Note
                        </button>
                    </div>

                    <div className="sidebar-list">
                        {archives.length === 0 ? (
                            <div className="sidebar-empty">
                                No archives yet.<br />
                                Create a note and save it to get started.
                            </div>
                        ) : (
                            archives.map((archive) => (
                                <div
                                    key={archive.name}
                                    className={`archive-item ${archive.name === activeArchiveName ? "active" : ""}`}
                                    onClick={() => !busy && openArchive(archive.name)}
                                >
                                    <div className="archive-item-top">
                                        <span className="archive-item-name" title={archive.name}>{archive.name}</span>
                                        <div className="archive-item-actions">
                                            <button
                                                className="btn-icon-sm"
                                                onClick={(e) => { e.stopPropagation(); downloadEncryptedArchive(archive.name); }}
                                                disabled={busy}
                                                title="Download encrypted archive"
                                            >
                                                <IconDownload />
                                            </button>
                                            <button
                                                className="btn-icon-sm danger"
                                                onClick={(e) => { e.stopPropagation(); deleteArchive(archive.name); }}
                                                disabled={busy}
                                                title="Delete archive"
                                            >
                                                <IconTrash />
                                            </button>
                                        </div>
                                    </div>
                                    <div className="archive-item-meta">
                                        {formatSize(archive.size)} &middot; {formatDate(archive.uploadedAtUtc)}
                                    </div>
                                    {invalidArchives[archive.name] && (
                                        <div className="archive-item-error">{invalidArchives[archive.name]}</div>
                                    )}
                                </div>
                            ))
                        )}
                    </div>

                    <div className="sidebar-footer">
                        <button
                            className="btn-sidebar"
                            onClick={() => loadArchives().catch((error) => setStatus(error.message))}
                            disabled={busy}
                        >
                            <IconRefresh /> Refresh
                        </button>
                        <button className="btn-sidebar" onClick={openSettings} disabled={busy}>
                            <IconSettings /> Settings
                        </button>
                        <button className="btn-sidebar" onClick={logout} disabled={busy}>
                            <IconLogout /> Logout
                        </button>
                    </div>
                </aside>

                {/* ---- MAIN AREA ---- */}
                <main className="editor-main">
                    {showSettings ? (
                    <React.Fragment>
                    {/* ---- SETTINGS PAGE ---- */}
                    <div className="settings-page">
                        <div className="settings-container">
                            <div className="settings-header">
                                <button className="btn-back" onClick={() => saveSettingsPassword(true)} disabled={busy}>
                                    <IconArrowLeft /> Save and Return
                                </button>
                                <h2>Settings</h2>
                            </div>

                            <div className="settings-section">
                                <div className="settings-section-title">Master Password</div>
                                <div className="settings-field">
                                    <label>Master Password</label>
                                    <input
                                        type="password"
                                        value={settingsMasterPassword}
                                        onChange={(e) => setSettingsMasterPassword(e.target.value)}
                                        disabled={busy}
                                        autoComplete="new-password"
                                        placeholder="Required for all note archives"
                                    />
                                </div>
                                <div className="settings-actions">
                                    <button className="btn-sm" onClick={() => saveSettingsPassword(false)} disabled={busy}>Update Password</button>
                                    <button className="btn-sm danger" onClick={forgetMasterPassword} disabled={busy}>Delete Stored Password</button>
                                </div>
                                <div className="settings-hint">
                                    The master password is used to encrypt and decrypt your notes.
                                    It is required for every archive and is persisted in browser storage.
                                    Encryption: AES-256-GCM with PBKDF2 key derivation (210,000 iterations).
                                </div>
                            </div>
                        </div>
                    </div>

                    {/* Status Bar */}
                    <div className={`status-bar ${statusError ? "error" : ""}`}>
                        {busy && <span className="spinner" />}
                        <span>{status}</span>
                    </div>
                    </React.Fragment>
                    ) : (
                    <React.Fragment>
                    {/* ---- EDITOR VIEW ---- */}
                    {/* Toolbar */}
                    <div className="toolbar">
                        <button className="btn-icon" onClick={() => setSidebarOpen(!sidebarOpen)} title="Toggle sidebar">
                            <IconMenu />
                        </button>
                        <input
                            className="archive-name-input"
                            type="text"
                            value={noteArchiveName}
                            onChange={(e) => setNoteArchiveName(e.target.value)}
                            disabled={busy}
                            placeholder="Archive name..."
                            title="Archive file name"
                        />
                        <div className="toolbar-actions">
                            <button className="btn-primary" onClick={saveNoteArchive} disabled={busy} title="Save encrypted note">
                                <IconSave /> <span>Save</span>
                            </button>
                            <button className="btn-ghost" onClick={exportCurrentZip} disabled={busy} title="Export decrypted zip">
                                <IconExport /> <span>Export</span>
                            </button>
                            <div className="toolbar-divider" />
                            <button
                                className={`btn-icon ${showAttachments ? "active" : ""}`}
                                onClick={() => setShowAttachments(!showAttachments)}
                                title="Attachments"
                            >
                                <IconPaperclip />
                                {attachments.length > 0 && <span className="badge">{attachments.length}</span>}
                            </button>
                        </div>
                    </div>

                    {/* Note Editor */}
                    <textarea
                        className="note-editor"
                        value={noteText}
                        onChange={(e) => { setNoteText(e.target.value); setNoteModified(true); }}
                        disabled={busy}
                        placeholder="Start writing your note..."
                    />

                    {/* Attachments Panel (collapsible) */}
                    {showAttachments && (
                        <div className="attachments-panel">
                            <div className="attachments-header">
                                <span className="attachments-title">
                                    Attachments {attachments.length > 0 && `(${attachments.length})`}
                                </span>
                                <div className="attachments-add-buttons">
                                    <button className="btn-attach" onClick={() => fileInputRef.current?.click()} disabled={busy}>
                                        <IconFile /> Files
                                    </button>
                                    <button className="btn-attach" onClick={() => folderInputRef.current?.click()} disabled={busy}>
                                        <IconFolder /> Folder
                                    </button>
                                </div>
                            </div>
                            {attachments.length === 0 ? (
                                <div className="attachments-empty">No attachments added. Use the buttons above to add files.</div>
                            ) : (
                                <div className="attachments-list">
                                    {attachments.map((attachment) => (
                                        <div key={attachment.id} className="attachment-item">
                                            <span className="attachment-name" title={attachment.archivePath}>
                                                {attachment.archivePath}
                                            </span>
                                            <span className="attachment-size">{formatSize(attachment.size)}</span>
                                            <div className="attachment-actions">
                                                <button
                                                    className="btn-att-action"
                                                    onClick={() => downloadAttachment(attachment)}
                                                    disabled={busy}
                                                    title="Download"
                                                >
                                                    <IconDownload />
                                                </button>
                                                <button
                                                    className="btn-att-action danger"
                                                    onClick={() => removeAttachment(attachment.archivePath)}
                                                    disabled={busy}
                                                    title="Remove"
                                                >
                                                    <IconX />
                                                </button>
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            )}
                        </div>
                    )}

                    {/* Hidden file inputs */}
                    <input
                        ref={fileInputRef}
                        type="file"
                        multiple
                        className="hidden-input"
                        onChange={(e) => addAttachmentSelection(e.target.files)}
                        disabled={busy}
                    />
                    <input
                        ref={folderInputRef}
                        type="file"
                        multiple
                        className="hidden-input"
                        onChange={(e) => addFolderAsZipAttachment(e.target.files)}
                        disabled={busy}
                    />

                    {/* Status Bar */}
                    <div className={`status-bar ${statusError ? "error" : ""}`}>
                        {busy && <span className="spinner" />}
                        {activeArchiveName && (
                            <>
                                <span className="status-bar-archive">{activeArchiveName}</span>
                                <span className="status-bar-sep">&middot;</span>
                            </>
                        )}
                        <span>{status}</span>
                    </div>
                    </React.Fragment>
                    )}
                </main>
            </div>
        );
    }

    ReactDOM.createRoot(document.getElementById("root")).render(<App />);
