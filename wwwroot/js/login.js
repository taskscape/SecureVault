async function checkExistingSession() {
        const response = await fetch("/api/auth/status", { credentials: "same-origin" });
        if (!response.ok) {
            return;
        }

        const payload = await response.json();
        if (payload.authenticated) {
            window.location.replace("/");
        }
    }

    async function login(username, password) {
        const response = await fetch("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            credentials: "same-origin",
            body: JSON.stringify({ username, password })
        });

        if (!response.ok) {
            const payload = await response.json().catch(() => null);
            throw new Error(payload?.error ?? "Invalid username or password.");
        }
    }

    const form = document.getElementById("loginForm");
    const status = document.getElementById("status");
    const submitButton = document.getElementById("submitButton");

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        status.textContent = "";
        submitButton.disabled = true;

        const formData = new FormData(form);
        const username = String(formData.get("username") ?? "");
        const password = String(formData.get("password") ?? "");

        try {
            await login(username, password);
            window.location.replace("/");
        } catch (error) {
            status.textContent = error instanceof Error ? error.message : "Sign-in failed.";
        } finally {
            submitButton.disabled = false;
        }
    });

    checkExistingSession().catch(() => {
        // Keep users on login page when status check fails.
    });
