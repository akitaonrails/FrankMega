// FrankMega Vanilla ES Module — Zero External Dependencies
// Preserves 100% of Rails Stimulus data-controller, data-*-target, data-*-value,
// data-action, and data-turbo-confirm DOM contracts under strict nonce-based CSP (no unsafe-eval).

function getCsrfToken() {
  return document.querySelector("meta[name='csrf-token']")?.content || "";
}

// ============================================================================
// 1. `[data-turbo-confirm]` Destructive Action Confirmation
// ============================================================================
function initConfirmDialogs() {
  document.addEventListener(
    "click",
    (event) => {
      const trigger = event.target.closest("[data-turbo-confirm]");
      if (!trigger) return;
      // For submit buttons inside forms, let the submit listener handle it unless type="button"
      if (trigger.tagName === "BUTTON" && trigger.type === "button") {
        if (!window.confirm(trigger.dataset.turboConfirm)) {
          event.preventDefault();
          event.stopImmediatePropagation();
        }
      }
    },
    true
  );

  document.addEventListener(
    "submit",
    (event) => {
      const submitter = event.submitter;
      const confirmEl =
        (submitter && submitter.dataset?.turboConfirm ? submitter : null) ||
        (event.target.dataset?.turboConfirm ? event.target : null) ||
        event.target.querySelector("[data-turbo-confirm]");
      const msg = confirmEl?.dataset?.turboConfirm;
      if (msg && !window.confirm(msg)) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    },
    true
  );
}

// ============================================================================
// 2. `theme` Controller (`data-controller="theme"`, `click->theme#toggle`)
// ============================================================================
function applyTheme() {
  try {
    const saved = localStorage.getItem("theme");
    if (
      saved === "dark" ||
      (!saved && window.matchMedia("(prefers-color-scheme: dark)").matches)
    ) {
      document.documentElement.classList.add("dark");
    } else {
      document.documentElement.classList.remove("dark");
    }
  } catch {
    // Ignore storage access errors in restricted privacy modes
  }
}

function toggleTheme() {
  const isDark = document.documentElement.classList.contains("dark");
  if (isDark) {
    document.documentElement.classList.remove("dark");
    try {
      localStorage.setItem("theme", "light");
    } catch {
      // Ignore
    }
  } else {
    document.documentElement.classList.add("dark");
    try {
      localStorage.setItem("theme", "dark");
    } catch {
      // Ignore
    }
  }
}

// ============================================================================
// 3. `dropdown` Controller (`data-controller="dropdown"`, `data-dropdown-target="menu"`)
// ============================================================================
function initDropdowns() {
  document.addEventListener("click", (event) => {
    const toggleBtn = event.target.closest("[data-action*='dropdown#toggle']");
    const activeRoot = toggleBtn
      ? toggleBtn.closest("[data-controller~='dropdown']")
      : null;

    document.querySelectorAll("[data-controller~='dropdown']").forEach((root) => {
      const menu = root.querySelector("[data-dropdown-target='menu']");
      if (!menu) return;
      if (root === activeRoot) {
        menu.classList.toggle("hidden");
      } else if (!root.contains(event.target)) {
        menu.classList.add("hidden");
      }
    });
  });
}

// ============================================================================
// 4. `clipboard` Controller (`data-controller="clipboard"`, `data-clipboard-target="source"`)
// ============================================================================
async function handleClipboardCopy(button) {
  const root = button.closest("[data-controller~='clipboard']");
  if (!root) return;
  const source = root.querySelector("[data-clipboard-target='source']");
  if (!source) return;

  const copiedText = root.dataset.clipboardCopiedTextValue || "Copied!";
  const text = source.value || source.textContent || "";

  try {
    await navigator.clipboard.writeText(text);
    const original = button.textContent;
    button.textContent = copiedText;
    setTimeout(() => {
      button.textContent = original;
    }, 2000);
  } catch {
    if (typeof source.select === "function") {
      source.select();
      document.execCommand("copy");
    }
  }
}

// ============================================================================
// 5. `notification` Controller (`data-controller="notification"`, auto-dismiss toast)
// ============================================================================
const initializedNotifications = new WeakSet();

function bindNotificationElement(el) {
  if (initializedNotifications.has(el)) return;
  initializedNotifications.add(el);

  const duration = Number(el.dataset.notificationDurationValue || "5000") || 5000;
  setTimeout(() => {
    el.classList.add("opacity-0", "translate-x-full", "transition-all", "duration-300");
    setTimeout(() => {
      el.remove();
    }, 300);
  }, duration);
}

function scanNotifications(root = document) {
  if (root.matches?.("[data-controller~='notification']")) {
    bindNotificationElement(root);
  }
  root
    .querySelectorAll?.("[data-controller~='notification']")
    .forEach(bindNotificationElement);
}

// ============================================================================
// 6. `upload` Controller (3-step chunked upload + drag/drop + progress)
// ============================================================================
const initializedUploadForms = new WeakSet();

function formatHumanBytes(bytes) {
  if (bytes === 0) return "0 Bytes";
  const k = 1024;
  const sizes = ["Bytes", "KB", "MB", "GB", "TB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

function isInvalidUploadFilename(name) {
  if (new Blob([name]).size > 255) return true;
  // eslint-disable-next-line no-control-regex
  return /[\x00-\x1f\x7f/:*?"<>|\\]/.test(name);
}

function bindUploadForm(form) {
  if (initializedUploadForms.has(form)) return;
  initializedUploadForms.add(form);

  const target = (name) => form.querySelector(`[data-upload-target='${name}']`);
  const dropzone = target("dropzone");
  const input = target("input");
  const preview = target("preview");
  const filenameEl = target("filename");
  const filesizeEl = target("filesize");
  const progress = target("progress");
  const progressBar = target("progressBar");
  const progressText = target("progressText");
  const errorEl = target("error");
  const submitBtn = target("submit");

  const maxFileSize = Number(form.dataset.uploadMaxFileSizeValue || "1073741824");
  const chunkSizeDefault = Number(form.dataset.uploadChunkSizeValue || "94371840");
  const storageRemaining = Number(form.dataset.uploadStorageRemainingValue || "1073741824");
  const chunkStartUrl = form.dataset.uploadChunkStartUrlValue || "/uploads/chunked/start";
  const chunkUrlTemplate =
    form.dataset.uploadChunkUrlTemplateValue || "/uploads/chunked/:id/chunks";
  const chunkCompleteUrlTemplate =
    form.dataset.uploadChunkCompleteUrlTemplateValue || "/uploads/chunked/:id/complete";

  const errorTooLarge =
    form.dataset.uploadErrorTooLargeValue || "File exceeds the maximum size of 1 GB.";
  const errorQuotaExceeded =
    form.dataset.uploadErrorQuotaExceededValue ||
    "File exceeds your remaining storage quota.";
  const errorInvalidFilename =
    form.dataset.uploadErrorInvalidFilenameValue ||
    "Filename contains invalid characters or is too long.";
  const progressPreparing =
    form.dataset.uploadProgressPreparingValue || "Preparing upload...";
  const progressUploading = form.dataset.uploadProgressUploadingValue || "Uploading";
  const progressProcessing =
    form.dataset.uploadProgressProcessingValue || "Processing file...";

  function showError(msg) {
    if (errorEl) {
      errorEl.textContent = msg;
      errorEl.classList.remove("hidden");
    }
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.classList.add("opacity-50", "cursor-not-allowed");
      submitBtn.classList.remove("cursor-pointer");
    }
  }

  function hideError() {
    if (errorEl) {
      errorEl.textContent = "";
      errorEl.classList.add("hidden");
    }
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.classList.remove("opacity-50", "cursor-not-allowed");
      submitBtn.classList.add("cursor-pointer");
    }
  }

  function hidePreview() {
    if (preview) preview.classList.add("hidden");
  }

  function showPreview(file) {
    if (preview) preview.classList.remove("hidden");
    if (filenameEl) filenameEl.textContent = file.name;
    if (filesizeEl) filesizeEl.textContent = formatHumanBytes(file.size);
  }

  function setUploading(uploading) {
    if (!submitBtn) return;
    submitBtn.disabled = uploading;
    submitBtn.classList.toggle("opacity-50", uploading);
    submitBtn.classList.toggle("cursor-not-allowed", uploading);
    submitBtn.classList.toggle("cursor-pointer", !uploading);
  }

  function showProgress(text, percent) {
    if (progress) progress.classList.remove("hidden");
    if (progressBar) progressBar.style.width = `${Math.round(percent)}%`;
    if (progressText) progressText.textContent = text;
  }

  function hideProgress() {
    if (progress) progress.classList.add("hidden");
    if (progressBar) progressBar.style.width = "0%";
  }

  function validateFile(file) {
    if (isInvalidUploadFilename(file.name)) return errorInvalidFilename;
    if (file.size > maxFileSize) return errorTooLarge;
    if (file.size > storageRemaining) return errorQuotaExceeded;
    return null;
  }

  function handleFile(file) {
    const err = validateFile(file);
    if (err) {
      showError(err);
      hidePreview();
    } else {
      hideError();
      showPreview(file);
    }
  }

  async function postForm(url, data) {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "X-CSRF-Token": getCsrfToken(),
      },
      credentials: "same-origin",
      body: data,
    });
    const json = await response.json();
    if (!response.ok) {
      throw new Error((json.errors || ["Upload failed."]).join(" "));
    }
    return json;
  }

  if (dropzone) {
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("border-primary", "bg-red-50", "dark:bg-red-900/10");
    });
    dropzone.addEventListener("dragenter", (e) => {
      e.preventDefault();
    });
    dropzone.addEventListener("dragleave", (e) => {
      e.preventDefault();
      dropzone.classList.remove("border-primary", "bg-red-50", "dark:bg-red-900/10");
    });
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("border-primary", "bg-red-50", "dark:bg-red-900/10");
      const files = e.dataTransfer?.files;
      if (files && files.length > 0 && input) {
        input.files = files;
        handleFile(files[0]);
      }
    });
  }

  if (input) {
    input.addEventListener("change", () => {
      const file = input.files?.[0];
      if (file) handleFile(file);
    });
  }

  form.addEventListener("submit", async (event) => {
    const file = input?.files?.[0];
    if (!file) return;

    event.preventDefault();
    event.stopImmediatePropagation();

    const err = validateFile(file);
    if (err) {
      showError(err);
      return;
    }

    setUploading(true);
    showProgress(progressPreparing, 0);

    try {
      const startData = new FormData(form);
      startData.delete("file");
      startData.append("filename", file.name);
      startData.append("byte_size", String(file.size));
      startData.append("content_type", file.type);

      const upload = await postForm(chunkStartUrl, startData);
      const cSize = upload.chunk_size || chunkSizeDefault;
      const totalChunks = upload.total_chunks || Math.ceil(file.size / cSize);
      const chunkUrl = chunkUrlTemplate.replace(":id", encodeURIComponent(upload.upload_id));

      for (let index = 0; index < totalChunks; index++) {
        const start = index * cSize;
        const slice = file.slice(start, Math.min(start + cSize, file.size));
        const chunkData = new FormData();
        chunkData.append("index", String(index));
        chunkData.append("chunk", slice, file.name);

        await postForm(chunkUrl, chunkData);
        showProgress(
          `${progressUploading} ${index + 1}/${totalChunks}`,
          ((index + 1) / totalChunks) * 100
        );
      }

      showProgress(progressProcessing, 100);
      const completeUrl = chunkCompleteUrlTemplate.replace(
        ":id",
        encodeURIComponent(upload.upload_id)
      );
      const result = await postForm(completeUrl, new FormData());
      window.location.href = result.redirect_url;
    } catch (error) {
      showError(error.message || "Upload failed.");
      hideProgress();
      setUploading(false);
    }
  });
}

// ============================================================================
// 7. `webauthn` Controller (`register` & `authenticate`)
// ============================================================================
function base64urlToBuffer(base64url) {
  const base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
  const padding = "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(base64 + padding);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0)).buffer;
}

function bufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function serializeWebauthnCredential(credential) {
  const response = credential.response;
  const data = {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    response: {},
  };

  if (response.attestationObject) {
    data.response.attestationObject = bufferToBase64url(response.attestationObject);
    data.response.clientDataJSON = bufferToBase64url(response.clientDataJSON);
  }

  if (response.authenticatorData) {
    data.response.authenticatorData = bufferToBase64url(response.authenticatorData);
    data.response.clientDataJSON = bufferToBase64url(response.clientDataJSON);
    data.response.signature = bufferToBase64url(response.signature);
    if (response.userHandle) {
      data.response.userHandle = bufferToBase64url(response.userHandle);
    }
  }

  return data;
}

async function handleWebauthnRegister(button) {
  const root = button.closest("[data-controller~='webauthn']") || button;
  const pwdInput = root.querySelector("[data-webauthn-target='currentPassword']");

  const promptMsg =
    button.dataset.webauthnPromptValue ||
    root.dataset.webauthnPromptValue ||
    "Give this passkey a name:";
  const defaultName =
    button.dataset.webauthnDefaultNameValue ||
    root.dataset.webauthnDefaultNameValue ||
    "My Passkey";
  const registerFailed =
    button.dataset.webauthnRegisterFailedValue ||
    root.dataset.webauthnRegisterFailedValue ||
    "Failed to register passkey: ";
  const unknownError =
    button.dataset.webauthnUnknownErrorValue ||
    root.dataset.webauthnUnknownErrorValue ||
    "Unknown error";

  if (!pwdInput || !pwdInput.value) {
    window.alert(registerFailed + "Current password is required");
    return;
  }

  try {
    const response = await fetch("/webauthn/credentials/new", {
      headers: {
        Accept: "application/json",
        "X-CSRF-Token": getCsrfToken(),
      },
      credentials: "same-origin",
    });
    const options = await response.json();

    options.challenge = base64urlToBuffer(options.challenge);
    options.user.id = base64urlToBuffer(options.user.id);
    if (options.excludeCredentials) {
      options.excludeCredentials = options.excludeCredentials.map((cred) => ({
        ...cred,
        id: base64urlToBuffer(cred.id),
      }));
    }

    const credential = await navigator.credentials.create({ publicKey: options });
    const nickname = window.prompt(promptMsg, defaultName);
    if (!nickname) return;

    const createResponse = await fetch("/webauthn/credentials", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-CSRF-Token": getCsrfToken(),
      },
      credentials: "same-origin",
      body: JSON.stringify({
        credential: serializeWebauthnCredential(credential),
        nickname,
        current_password: pwdInput.value,
      }),
    });

    if (createResponse.ok) {
      window.location.reload();
    } else {
      const error = await createResponse.json();
      window.alert(registerFailed + (error.error || unknownError));
    }
  } catch (e) {
    if (e?.name !== "NotAllowedError") {
      console.error("WebAuthn registration error:", e);
    }
  } finally {
    pwdInput.value = "";
  }
}

async function handleWebauthnAuthenticate(button) {
  const authFailed =
    button.dataset.webauthnAuthFailedValue || "Authentication failed: ";
  const unknownError =
    button.dataset.webauthnUnknownErrorValue || "Unknown error";

  try {
    const emailInput = document.querySelector("[data-webauthn-target='email']");
    const email = emailInput ? emailInput.value : "";

    const response = await fetch(
      `/webauthn/session/new?email_address=${encodeURIComponent(email)}`,
      {
        headers: {
          Accept: "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
        credentials: "same-origin",
      }
    );
    const options = await response.json();

    options.challenge = base64urlToBuffer(options.challenge);
    if (options.allowCredentials) {
      options.allowCredentials = options.allowCredentials.map((cred) => ({
        ...cred,
        id: base64urlToBuffer(cred.id),
      }));
    }

    const credential = await navigator.credentials.get({ publicKey: options });
    const authResponse = await fetch("/webauthn/session", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-CSRF-Token": getCsrfToken(),
      },
      credentials: "same-origin",
      body: JSON.stringify({
        credential: serializeWebauthnCredential(credential),
      }),
    });

    const result = await authResponse.json();
    if (authResponse.ok && result.redirect_to) {
      window.location.href = result.redirect_to;
    } else {
      window.alert(authFailed + (result.error || unknownError));
    }
  } catch (e) {
    if (e?.name !== "NotAllowedError") {
      console.error("WebAuthn authentication error:", e);
    }
  }
}

// ============================================================================
// 8. Real-Time Download Notifications SSE Client (`/notifications/stream`)
// ============================================================================
function initNotificationsStream() {
  const toastContainer = document.getElementById("toast_notifications");
  if (!toastContainer || typeof window.EventSource !== "function") return;

  const source = new EventSource("/notifications/stream");

  function applyDownloadPayload(rawData) {
    if (!rawData) return;
    try {
      const payload = JSON.parse(rawData);
      if (payload.type === "disconnect") {
        source.close();
        return;
      }
      if (payload.file_id && payload.card_html) {
        const existingCard = document.getElementById(`shared_file_${payload.file_id}`);
        if (existingCard) {
          existingCard.outerHTML = payload.card_html;
        }
      }
      if (payload.toast_html) {
        toastContainer.insertAdjacentHTML("beforeend", payload.toast_html);
        scanNotifications(toastContainer);
      }
    } catch {
      // Ignore malformed keepalive frames
    }
  }

  source.addEventListener("download", (event) => applyDownloadPayload(event.data));
  source.addEventListener("message", (event) => applyDownloadPayload(event.data));
  source.addEventListener("disconnect", () => {
    source.close();
  });
}

// ============================================================================
// Bootstrap & Delegated Event Wiring
// ============================================================================
function bootstrap() {
  applyTheme();
  initConfirmDialogs();
  initDropdowns();
  scanNotifications(document);
  document
    .querySelectorAll("[data-controller~='upload']")
    .forEach(bindUploadForm);
  initNotificationsStream();

  // Delegated click actions for theme, clipboard, and webauthn
  document.addEventListener("click", (event) => {
    const themeBtn = event.target.closest("[data-action*='theme#toggle']");
    if (themeBtn) {
      toggleTheme();
      return;
    }

    const copyBtn = event.target.closest("[data-action*='clipboard#copy']");
    if (copyBtn) {
      handleClipboardCopy(copyBtn);
      return;
    }

    const regBtn = event.target.closest("[data-action*='webauthn#register']");
    if (regBtn) {
      handleWebauthnRegister(regBtn);
      return;
    }

    const authBtn = event.target.closest("[data-action*='webauthn#authenticate']");
    if (authBtn) {
      handleWebauthnAuthenticate(authBtn);
    }
  });

  // Observe dynamically appended toast notifications
  const observer = new MutationObserver((mutations) => {
    for (const mutation of mutations) {
      for (const node of mutation.addedNodes) {
        if (node.nodeType === Node.ELEMENT_NODE) {
          scanNotifications(node);
        }
      }
    }
  });
  if (document.body) {
    observer.observe(document.body, { childList: true, subtree: true });
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootstrap);
} else {
  bootstrap();
}
