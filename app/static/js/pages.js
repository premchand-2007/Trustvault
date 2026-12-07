/* TrustVault Page Controllers */

(function () {
  "use strict";

  const {
    apiFetch,
    showToast,
    formatBytes,
    formatDate,
    clearElement,
    createBadge,
    confirmAction,
    openSecureViewer,
  } = window.TrustVault;

  function showFormAlert(elId, message, type = "danger") {
    const el = document.getElementById(elId);
    if (!el) return;
    el.className = `alert alert-${type}`;
    el.textContent = message;
  }

  function actionBadgeClass(action) {
    if (action === "ACCESS_DENIED" || action === "LOGIN_FAILURE") return "text-bg-danger";
    if (action === "DOCUMENT_REVOKE" || action === "DOCUMENT_DELETE") return "text-bg-warning";
    if (action === "DOCUMENT_SHARE" || action === "DOCUMENT_UPLOAD") return "text-bg-primary";
    if (action === "LOGIN_SUCCESS" || action === "USER_REGISTER") return "text-bg-success";
    return "text-bg-secondary";
  }

  function initRegister() {
    const form = document.getElementById("register-form");
    if (!form) return;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("reg-submit-btn");
      const username = document.getElementById("reg-username").value.trim();
      const email = document.getElementById("reg-email").value.trim();
      const password = document.getElementById("reg-password").value;
      const confirm_password = document.getElementById("reg-confirm").value;

      if (password !== confirm_password) {
        showFormAlert("register-alert", "Passwords do not match.");
        return;
      }

      btn.disabled = true;
      btn.textContent = "Creating account...";
      try {
        await apiFetch("/auth/register", {
          method: "POST",
          body: JSON.stringify({ username, email, password, confirm_password }),
        });
        showFormAlert("register-alert", "Account created! Redirecting to sign in...", "success");
        setTimeout(() => {
          window.location.href = "/login";
        }, 900);
      } catch (err) {
        showFormAlert("register-alert", err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "Register Account";
      }
    });
  }

  function initLogin() {
    const form = document.getElementById("login-form");
    if (!form) return;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("login-submit-btn");
      const email = document.getElementById("login-email").value.trim();
      const password = document.getElementById("login-password").value;

      btn.disabled = true;
      btn.textContent = "Signing in...";
      try {
        await apiFetch("/auth/login", {
          method: "POST",
          body: JSON.stringify({ email, password }),
        });
        window.location.href = "/dashboard";
      } catch (err) {
        showFormAlert("login-alert", err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = "Sign In";
      }
    });
  }

  async function initDashboard() {
    try {
      const [owned, shared, activity] = await Promise.all([
        apiFetch("/documents/owned"),
        apiFetch("/documents/shared-with-me"),
        apiFetch("/audit/my-activity?limit=8"),
      ]);

      document.getElementById("stat-owned").textContent = String(owned.length);
      document.getElementById("stat-shared").textContent = String(shared.length);

      let activeShares = 0;
      const permCalls = owned.slice(0, 15).map((doc) => apiFetch(`/documents/${doc.id}/permissions`));
      const permLists = await Promise.all(permCalls);
      permLists.forEach((list) => {
        activeShares += list.filter((p) => p.is_active).length;
      });
      document.getElementById("stat-active-shares").textContent = String(activeShares);

      const badge = document.getElementById("dash-chain-badge");
      if (activity.chain_valid) {
        badge.className = "badge text-bg-success";
        badge.textContent = "Hash Chain Verified";
      } else {
        badge.className = "badge text-bg-danger";
        badge.textContent = "Chain Integrity Alert";
      }

      const tbody = document.getElementById("dash-activity-body");
      clearElement(tbody);
      if (!activity.events.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.className = "text-center text-muted py-4";
        td.textContent = "No audit events recorded yet.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      activity.events.forEach((ev) => {
        const tr = document.createElement("tr");

        const tdAct = document.createElement("td");
        tdAct.appendChild(createBadge(ev.action, actionBadgeClass(ev.action)));

        const tdDoc = document.createElement("td");
        tdDoc.textContent = ev.document_name || (ev.document_id ? ev.document_id.slice(0, 8) : "—");

        const tdTs = document.createElement("td");
        tdTs.textContent = formatDate(ev.timestamp);

        const tdHash = document.createElement("td");
        const code = document.createElement("span");
        code.className = "tv-hash-mono";
        code.textContent = ev.current_hash.slice(0, 12) + "…";
        tdHash.appendChild(code);

        tr.append(tdAct, tdDoc, tdTs, tdHash);
        tbody.appendChild(tr);
      });
    } catch (err) {
      showToast(err.message || "Failed to load dashboard.", "danger");
    }
  }

  async function initMyDocuments() {
    const tbody = document.getElementById("my-docs-body");
    if (!tbody) return;

    async function load() {
      try {
        const docs = await apiFetch("/documents/owned");
        clearElement(tbody);
        if (!docs.length) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 6;
          td.className = "text-center text-muted py-4";
          td.textContent = "You have not uploaded any documents yet.";
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }

        docs.forEach((doc) => {
          const tr = document.createElement("tr");

          const tdName = document.createElement("td");
          tdName.className = "fw-semibold";
          tdName.textContent = doc.original_filename;

          const tdType = document.createElement("td");
          tdType.className = "small text-muted";
          tdType.textContent = doc.content_type;

          const tdSize = document.createElement("td");
          tdSize.textContent = formatBytes(doc.file_size);

          const tdOwner = document.createElement("td");
          tdOwner.textContent = doc.owner_username;

          const tdDate = document.createElement("td");
          tdDate.className = "small";
          tdDate.textContent = formatDate(doc.created_at);

          const tdActions = document.createElement("td");
          tdActions.className = "text-end text-nowrap";

          const viewBtn = document.createElement("button");
          viewBtn.type = "button";
          viewBtn.className = "btn btn-sm btn-outline-primary me-1";
          viewBtn.textContent = "View";
          viewBtn.addEventListener("click", () =>
            openSecureViewer(doc.id, doc.original_filename, doc.content_type, true)
          );

          const dlLink = document.createElement("a");
          dlLink.className = "btn btn-sm btn-outline-success me-1";
          dlLink.href = `/documents/${encodeURIComponent(doc.id)}/download`;
          dlLink.textContent = "Download";

          const shareLink = document.createElement("a");
          shareLink.className = "btn btn-sm btn-outline-secondary me-1";
          shareLink.href = `/share?doc=${encodeURIComponent(doc.id)}`;
          shareLink.textContent = "Share";

          const manageLink = document.createElement("a");
          manageLink.className = "btn btn-sm btn-outline-dark me-1";
          manageLink.href = `/manage-access?doc=${encodeURIComponent(doc.id)}`;
          manageLink.textContent = "Access";

          const delBtn = document.createElement("button");
          delBtn.type = "button";
          delBtn.className = "btn btn-sm btn-outline-danger";
          delBtn.textContent = "Delete";
          delBtn.addEventListener("click", async () => {
            const ok = await confirmAction({
              title: "Delete Confidential Document",
              message: `Permanently delete "${doc.original_filename}" and revoke all active shares?`,
              confirmLabel: "Delete Document",
              confirmClass: "btn-danger",
            });
            if (!ok) return;
            try {
              await apiFetch(`/documents/${encodeURIComponent(doc.id)}`, { method: "DELETE" });
              showToast("Document deleted and shares revoked.", "success");
              load();
            } catch (err) {
              showToast(err.message, "danger");
            }
          });

          tdActions.append(viewBtn, dlLink, shareLink, manageLink, delBtn);
          tr.append(tdName, tdType, tdSize, tdOwner, tdDate, tdActions);
          tbody.appendChild(tr);
        });
      } catch (err) {
        showToast(err.message, "danger");
      }
    }

    load();
  }

  function initUpload() {
    const form = document.getElementById("upload-form");
    const dropzone = document.getElementById("upload-dropzone");
    const input = document.getElementById("upload-file-input");
    const label = document.getElementById("upload-filename-label");
    const submitBtn = document.getElementById("upload-submit-btn");
    const progWrap = document.getElementById("upload-progress-wrap");
    const progBar = document.getElementById("upload-progress-bar");
    if (!form || !input) return;

    const allowedExt = [".pdf", ".png", ".jpg", ".jpeg", ".txt", ".md", ".csv", ".json"];
    const maxBytes = 10 * 1024 * 1024;
    let selectedFile = null;

    function handleFile(file) {
      if (!file) return;
      const lower = file.name.toLowerCase();
      const validExt = allowedExt.some((ext) => lower.endsWith(ext));
      if (!validExt) {
        showFormAlert("upload-alert", `Unsupported file type. Allowed: ${allowedExt.join(", ")}`);
        submitBtn.disabled = true;
        return;
      }
      if (file.size === 0 || file.size > maxBytes) {
        showFormAlert("upload-alert", "File must be between 1 byte and 10 MB.");
        submitBtn.disabled = true;
        return;
      }
      selectedFile = file;
      label.textContent = `${file.name} (${formatBytes(file.size)})`;
      document.getElementById("upload-alert").className = "alert d-none";
      submitBtn.disabled = false;
    }

    dropzone.addEventListener("click", () => input.click());
    input.addEventListener("change", () => handleFile(input.files[0]));
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer.files.length) handleFile(e.dataTransfer.files[0]);
    });

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!selectedFile) return;

      const fd = new FormData();
      fd.append("file", selectedFile);

      const csrfMatch = document.cookie.match(/(?:^|;\s*)tv_csrf=([^;]+)/);
      const csrfToken = csrfMatch ? decodeURIComponent(csrfMatch[1]) : "";

      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/documents/upload", true);
      xhr.withCredentials = true;
      if (csrfToken) xhr.setRequestHeader("X-CSRF-Token", csrfToken);

      progWrap.classList.remove("d-none");
      progBar.style.width = "0%";
      submitBtn.disabled = true;

      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) {
          const pct = Math.round((ev.loaded / ev.total) * 100);
          progBar.style.width = `${pct}%`;
        }
      };

      xhr.onload = () => {
        submitBtn.disabled = false;
        if (xhr.status >= 200 && xhr.status < 300) {
          progBar.style.width = "100%";
          showFormAlert("upload-alert", "Document encrypted & stored privately!", "success");
          showToast("Document uploaded securely.", "success");
          selectedFile = null;
          input.value = "";
          label.textContent = "Click or drag a confidential file here";
          submitBtn.disabled = true;
        } else {
          let detail = `Upload failed (${xhr.status})`;
          try {
            const parsed = JSON.parse(xhr.responseText);
            if (parsed.detail) detail = parsed.detail;
          } catch {}
          showFormAlert("upload-alert", detail, "danger");
        }
      };

      xhr.onerror = () => {
        submitBtn.disabled = false;
        showFormAlert("upload-alert", "Network error during upload.", "danger");
      };

      xhr.send(fd);
    });
  }

  async function initSharedWithMe() {
    const tbody = document.getElementById("shared-docs-body");
    if (!tbody) return;
    try {
      const items = await apiFetch("/documents/shared-with-me");
      clearElement(tbody);
      if (!items.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "text-center text-muted py-4";
        td.textContent = "No documents are currently shared with you.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      items.forEach((item) => {
        const tr = document.createElement("tr");

        const tdName = document.createElement("td");
        tdName.className = "fw-semibold";
        tdName.textContent = item.original_filename;

        const tdBy = document.createElement("td");
        tdBy.textContent = `${item.owner_username} (${item.owner_email})`;

        const tdPerm = document.createElement("td");
        tdPerm.appendChild(
          createBadge(
            item.permission_level,
            item.permission_level === "DOWNLOAD" ? "text-bg-success" : "text-bg-info"
          )
        );

        const tdDate = document.createElement("td");
        tdDate.className = "small";
        tdDate.textContent = formatDate(item.shared_at);

        const tdActions = document.createElement("td");
        tdActions.className = "text-end text-nowrap";

        const canDownload = item.permission_level === "DOWNLOAD";
        const viewBtn = document.createElement("button");
        viewBtn.type = "button";
        viewBtn.className = "btn btn-sm btn-outline-primary me-1";
        viewBtn.textContent = "View";
        viewBtn.addEventListener("click", () =>
          openSecureViewer(item.document_id, item.original_filename, item.content_type, canDownload)
        );
        tdActions.appendChild(viewBtn);

        if (canDownload) {
          const dlLink = document.createElement("a");
          dlLink.className = "btn btn-sm btn-outline-success";
          dlLink.href = `/documents/${encodeURIComponent(item.document_id)}/download`;
          dlLink.textContent = "Download";
          tdActions.appendChild(dlLink);
        }

        tr.append(tdName, tdBy, tdPerm, tdDate, tdActions);
        tbody.appendChild(tr);
      });
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function initSharePage() {
    const docSelect = document.getElementById("share-doc-select");
    const searchInput = document.getElementById("share-recipient-search");
    const searchBtn = document.getElementById("share-search-btn");
    const resultsBox = document.getElementById("share-search-results");
    const form = document.getElementById("share-form");
    if (!form) return;

    const params = new URLSearchParams(window.location.search);
    const preselect = params.get("doc");

    try {
      const docs = await apiFetch("/documents/owned");
      clearElement(docSelect);
      if (!docs.length) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No owned documents found — upload one first";
        docSelect.appendChild(opt);
      } else {
        docs.forEach((d) => {
          const opt = document.createElement("option");
          opt.value = d.id;
          opt.textContent = `${d.original_filename} (${formatBytes(d.file_size)})`;
          if (preselect && preselect === d.id) opt.selected = true;
          docSelect.appendChild(opt);
        });
      }
    } catch (err) {
      showToast(err.message, "danger");
    }

    async function runSearch() {
      const q = searchInput.value.trim();
      clearElement(resultsBox);
      if (q.length < 2) return;
      try {
        const users = await apiFetch(`/users/search?q=${encodeURIComponent(q)}`);
        if (!users.length) {
          const empty = document.createElement("div");
          empty.className = "list-group-item text-muted small";
          empty.textContent = "No matching registered users found.";
          resultsBox.appendChild(empty);
          return;
        }
        users.forEach((u) => {
          const item = document.createElement("button");
          item.type = "button";
          item.className = "list-group-item list-group-item-action d-flex justify-content-between align-items-center";
          const left = document.createElement("span");
          left.textContent = `${u.username} — ${u.email}`;
          const right = createBadge("Select", "text-bg-primary");
          item.append(left, right);
          item.addEventListener("click", () => {
            searchInput.value = u.email;
            clearElement(resultsBox);
          });
          resultsBox.appendChild(item);
        });
      } catch (err) {
        showToast(err.message, "danger");
      }
    }

    searchBtn.addEventListener("click", runSearch);
    searchInput.addEventListener("input", () => {
      if (searchInput.value.trim().length >= 2) runSearch();
      else clearElement(resultsBox);
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const docId = docSelect.value;
      const recipient_email = searchInput.value.trim();
      const permission_level = document.getElementById("share-permission-select").value;
      if (!docId) {
        showFormAlert("share-alert", "Please select a document.");
        return;
      }

      const btn = document.getElementById("share-submit-btn");
      btn.disabled = true;
      try {
        await apiFetch(`/documents/${encodeURIComponent(docId)}/share`, {
          method: "POST",
          body: JSON.stringify({ recipient_email, permission_level }),
        });
        showFormAlert("share-alert", `Shared with ${recipient_email} (${permission_level}).`, "success");
        showToast("Document permission granted.", "success");
      } catch (err) {
        showFormAlert("share-alert", err.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function initManageAccess() {
    const docSelect = document.getElementById("manage-doc-select");
    const tbody = document.getElementById("manage-perms-body");
    if (!docSelect || !tbody) return;

    const params = new URLSearchParams(window.location.search);
    const preselect = params.get("doc");

    async function loadPermissions(docId) {
      clearElement(tbody);
      if (!docId) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.className = "text-center text-muted py-4";
        td.textContent = "Select a document to view permissions.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      try {
        const perms = await apiFetch(`/documents/${encodeURIComponent(docId)}/permissions`);
        clearElement(tbody);
        if (!perms.length) {
          const tr = document.createElement("tr");
          const td = document.createElement("td");
          td.colSpan = 6;
          td.className = "text-center text-muted py-4";
          td.textContent = "This document is private (no shares granted).";
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }

        perms.forEach((p) => {
          const tr = document.createElement("tr");

          const tdUser = document.createElement("td");
          tdUser.className = "fw-semibold";
          tdUser.textContent = p.recipient_username;

          const tdEmail = document.createElement("td");
          tdEmail.textContent = p.recipient_email;

          const tdLevel = document.createElement("td");
          tdLevel.appendChild(
            createBadge(
              p.permission_level,
              p.permission_level === "DOWNLOAD" ? "text-bg-primary" : "text-bg-info"
            )
          );

          const tdStatus = document.createElement("td");
          tdStatus.appendChild(
            createBadge(p.is_active ? "ACTIVE" : "REVOKED", p.is_active ? "text-bg-success" : "text-bg-secondary")
          );

          const tdTime = document.createElement("td");
          tdTime.className = "small";
          tdTime.textContent = p.is_active ? formatDate(p.created_at) : `Revoked ${formatDate(p.revoked_at)}`;

          const tdAction = document.createElement("td");
          tdAction.className = "text-end";
          if (p.is_active) {
            const revBtn = document.createElement("button");
            revBtn.type = "button";
            revBtn.className = "btn btn-sm btn-outline-danger";
            revBtn.textContent = "Revoke Access";
            revBtn.addEventListener("click", async () => {
              const ok = await confirmAction({
                title: "Revoke Document Access",
                message: `Immediately revoke ${p.recipient_email}'s access? Subsequent requests will fail instantly.`,
                confirmLabel: "Revoke Immediately",
                confirmClass: "btn-danger",
              });
              if (!ok) return;
              try {
                await apiFetch(
                  `/documents/${encodeURIComponent(docId)}/permissions/${encodeURIComponent(p.id)}`,
                  { method: "DELETE" }
                );
                showToast("Access revoked immediately.", "success");
                loadPermissions(docId);
              } catch (err) {
                showToast(err.message, "danger");
              }
            });
            tdAction.appendChild(revBtn);
          } else {
            const span = document.createElement("span");
            span.className = "text-muted small";
            span.textContent = "Revoked";
            tdAction.appendChild(span);
          }

          tr.append(tdUser, tdEmail, tdLevel, tdStatus, tdTime, tdAction);
          tbody.appendChild(tr);
        });
      } catch (err) {
        showToast(err.message, "danger");
      }
    }

    try {
      const docs = await apiFetch("/documents/owned");
      clearElement(docSelect);
      if (!docs.length) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No owned documents";
        docSelect.appendChild(opt);
        loadPermissions("");
      } else {
        docs.forEach((d) => {
          const opt = document.createElement("option");
          opt.value = d.id;
          opt.textContent = d.original_filename;
          if (preselect && preselect === d.id) opt.selected = true;
          docSelect.appendChild(opt);
        });
        loadPermissions(docSelect.value);
      }
      docSelect.addEventListener("change", () => loadPermissions(docSelect.value));
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  async function initAuditLogs() {
    const actionSelect = document.getElementById("audit-action-filter");
    const searchInput = document.getElementById("audit-search-input");
    const statusBadge = document.getElementById("audit-chain-status");
    const tbody = document.getElementById("audit-logs-body");
    if (!tbody) return;

    let cachedEvents = [];

    function renderRows() {
      const q = searchInput.value.trim().toLowerCase();
      clearElement(tbody);
      const filtered = cachedEvents.filter((ev) => {
        if (!q) return true;
        const hay = `${ev.actor_email || ""} ${ev.actor_username || ""} ${ev.action} ${ev.document_name || ""} ${ev.current_hash}`.toLowerCase();
        return hay.includes(q);
      });

      if (!filtered.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.className = "text-center text-muted py-4";
        td.textContent = "No matching audit records.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      filtered.forEach((ev) => {
        const tr = document.createElement("tr");

        const tdId = document.createElement("td");
        tdId.textContent = String(ev.id);

        const tdActor = document.createElement("td");
        tdActor.textContent = ev.actor_email || ev.actor_id || "Anonymous";

        const tdAction = document.createElement("td");
        tdAction.appendChild(createBadge(ev.action, actionBadgeClass(ev.action)));

        const tdDoc = document.createElement("td");
        tdDoc.textContent = ev.document_name || (ev.document_id ? ev.document_id.slice(0, 8) : "—");

        const tdTime = document.createElement("td");
        tdTime.textContent = formatDate(ev.timestamp);

        const tdHash = document.createElement("td");
        const hashSpan = document.createElement("span");
        hashSpan.className = "tv-hash-mono";
        hashSpan.title = `prev: ${ev.previous_hash}\ncurr: ${ev.current_hash}`;
        hashSpan.textContent = ev.current_hash.slice(0, 16) + "…";
        tdHash.appendChild(hashSpan);

        tr.append(tdId, tdActor, tdAction, tdDoc, tdTime, tdHash);
        tbody.appendChild(tr);
      });
    }

    async function load() {
      try {
        const action = actionSelect.value;
        const url = action
          ? `/audit/my-activity?action=${encodeURIComponent(action)}&limit=150`
          : "/audit/my-activity?limit=150";
        const data = await apiFetch(url);
        cachedEvents = data.events || [];
        if (data.chain_valid) {
          statusBadge.className = "badge text-bg-success";
          statusBadge.textContent = "SHA-256 Chain VALID";
        } else {
          statusBadge.className = "badge text-bg-danger";
          statusBadge.textContent = "TAMPER DETECTED";
        }
        renderRows();
      } catch (err) {
        showToast(err.message, "danger");
      }
    }

    actionSelect.addEventListener("change", load);
    searchInput.addEventListener("input", renderRows);
    load();
  }

  async function initAdminDashboard() {
    const verifyBtn = document.getElementById("admin-verify-btn");
    const reportEl = document.getElementById("admin-verify-report");
    if (!verifyBtn) return;

    function updateIntegrityUI(integrity) {
      const badge = document.getElementById("admin-chain-badge");
      if (integrity.valid) {
        badge.className = "badge text-bg-success";
        badge.textContent = `VALID (${integrity.checked_records} rows)`;
      } else {
        badge.className = "badge text-bg-danger";
        badge.textContent = "TAMPERED";
      }
    }

    try {
      const [overview, users] = await Promise.all([
        apiFetch("/admin/overview"),
        apiFetch("/admin/users"),
      ]);

      document.getElementById("admin-total-users").textContent = String(overview.total_users);
      document.getElementById("admin-total-docs").textContent = String(overview.total_documents);
      document.getElementById("admin-total-perms").textContent = `${overview.active_permissions}/${overview.total_permissions}`;
      updateIntegrityUI(overview.integrity);

      const usersBody = document.getElementById("admin-users-body");
      clearElement(usersBody);
      users.forEach((u) => {
        const tr = document.createElement("tr");
        const td1 = document.createElement("td");
        td1.textContent = u.username;
        const td2 = document.createElement("td");
        td2.textContent = u.email;
        const td3 = document.createElement("td");
        td3.appendChild(createBadge(u.role, u.role === "ADMIN" ? "text-bg-danger" : "text-bg-primary"));
        tr.append(td1, td2, td3);
        usersBody.appendChild(tr);
      });

      const auditBody = document.getElementById("admin-audit-body");
      clearElement(auditBody);
      overview.recent_events.forEach((ev) => {
        const tr = document.createElement("tr");
        const tdId = document.createElement("td");
        tdId.textContent = String(ev.id);
        const tdActor = document.createElement("td");
        tdActor.textContent = ev.actor_email || "System";
        const tdAction = document.createElement("td");
        tdAction.appendChild(createBadge(ev.action, actionBadgeClass(ev.action)));
        const tdTs = document.createElement("td");
        tdTs.textContent = formatDate(ev.timestamp);
        const tdDigest = document.createElement("td");
        const span = document.createElement("span");
        span.className = "tv-hash-mono";
        span.textContent = ev.current_hash.slice(0, 12) + "…";
        tdDigest.appendChild(span);
        tr.append(tdId, tdActor, tdAction, tdTs, tdDigest);
        auditBody.appendChild(tr);
      });
    } catch (err) {
      showToast(err.message, "danger");
    }

    verifyBtn.addEventListener("click", async () => {
      verifyBtn.disabled = true;
      try {
        const result = await apiFetch("/admin/audit/verify");
        updateIntegrityUI(result);
        reportEl.className = `alert ${result.valid ? "alert-success" : "alert-danger"} mb-4`;
        reportEl.textContent = result.valid
          ? `Verification passed: ${result.checked_records}/${result.total_records} records intact. Head hash: ${result.head_hash}`
          : `Verification FAILED at ID ${result.broken_at_id}: ${result.error}`;
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        verifyBtn.disabled = false;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    const page = document.body.dataset.page;
    switch (page) {
      case "register":
        initRegister();
        break;
      case "login":
        initLogin();
        break;
      case "dashboard":
        initDashboard();
        break;
      case "my-documents":
        initMyDocuments();
        break;
      case "upload":
        initUpload();
        break;
      case "shared-with-me":
        initSharedWithMe();
        break;
      case "share":
        initSharePage();
        break;
      case "manage-access":
        initManageAccess();
        break;
      case "audit-logs":
        initAuditLogs();
        break;
      case "admin-dashboard":
        initAdminDashboard();
        break;
      default:
        break;
    }
  });
})();
