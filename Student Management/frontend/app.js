// Feature-detect Popover API for toast notifications in older browsers
if (!Object.hasOwn(HTMLElement.prototype, "popover")) {
  import("https://unpkg.com/@oddbird/popover-polyfill@latest/dist/popover.min.js").catch(() => {});
}

const TOKEN_KEY = "campustenant_token";

const state = {
  mode: "secure",
  user: null,
  tenants: [],
  students: [],
  teachers: [],
  pendingDeleteId: null,
};

// ---------------------------------------------------------------------------
// DOM References
// ---------------------------------------------------------------------------
const el = {
  modeBadge: document.getElementById("mode-badge"),
  dbBadge: document.getElementById("db-badge"),
  modeDescription: document.getElementById("mode-description"),
  sessionPill: document.getElementById("session-pill"),
  sessionUserLabel: document.getElementById("session-user-label"),
  sessionRoleBadge: document.getElementById("session-role-badge"),
  sessionTenantBadge: document.getElementById("session-tenant-badge"),
  logoutBtn: document.getElementById("logout-btn"),

  authView: document.getElementById("auth-view"),
  appView: document.getElementById("app-view"),

  tabLogin: document.getElementById("tab-login"),
  tabRegister: document.getElementById("tab-register"),
  panelLogin: document.getElementById("panel-login"),
  panelRegister: document.getElementById("panel-register"),

  loginForm: document.getElementById("login-form"),
  loginUsername: document.getElementById("login-username"),
  loginPassword: document.getElementById("login-password"),
  loginErrorBanner: document.getElementById("login-error-banner"),
  loginSubmitBtn: document.getElementById("login-submit-btn"),

  registerForm: document.getElementById("register-form"),
  regTenant: document.getElementById("reg-tenant"),
  registerErrorBanner: document.getElementById("register-error-banner"),
  registerSubmitBtn: document.getElementById("register-submit-btn"),

  navButtons: document.querySelectorAll(".nav-pill"),
  sections: {
    dashboard: document.getElementById("section-dashboard"),
    students: document.getElementById("section-students"),
    tenants: document.getElementById("section-tenants"),
  },

  dashboardSubheading: document.getElementById("dashboard-subheading"),
  dashboardViewSelect: document.getElementById("dashboard-view-select"),
  refreshDashboardBtn: document.getElementById("refresh-dashboard-btn"),
  dashboardError: document.getElementById("dashboard-error"),
  dashboardCards: document.getElementById("dashboard-cards"),
  dashboardDetail: document.getElementById("dashboard-detail"),

  addStudentBtn: document.getElementById("add-student-btn"),
  studentSearchForm: document.getElementById("student-search-form"),
  studentSearchInput: document.getElementById("student-search-input"),
  clearSearchBtn: document.getElementById("clear-search-btn"),
  vulnTenantFilterWrap: document.getElementById("vuln-tenant-filter-wrap"),
  vulnTenantFilter: document.getElementById("vuln-tenant-filter"),
  studentsError: document.getElementById("students-error"),
  studentsTbody: document.getElementById("students-tbody"),
  studentsEmpty: document.getElementById("students-empty"),

  createTenantForm: document.getElementById("create-tenant-form"),
  tenantsError: document.getElementById("tenants-error"),
  tenantsList: document.getElementById("tenants-list"),
  usersTbody: document.getElementById("users-tbody"),
  usersEmpty: document.getElementById("users-empty"),
  refreshTenantsBtn: document.getElementById("refresh-tenants-btn"),

  studentDialog: document.getElementById("student-dialog"),
  studentDialogTitle: document.getElementById("student-dialog-title"),
  studentDialogError: document.getElementById("student-dialog-error"),
  studentForm: document.getElementById("student-form"),
  studentIdField: document.getElementById("student-id-field"),
  studentVersionField: document.getElementById("student-version-field"),
  stuRoll: document.getElementById("stu-roll"),
  stuName: document.getElementById("stu-name"),
  stuEmail: document.getElementById("stu-email"),
  stuDept: document.getElementById("stu-dept"),
  stuYear: document.getElementById("stu-year"),
  stuGpa: document.getElementById("stu-gpa"),
  stuPhone: document.getElementById("stu-phone"),
  stuTeacher: document.getElementById("stu-teacher"),
  stuNotes: document.getElementById("stu-notes"),

  deleteDialog: document.getElementById("delete-dialog"),
  deleteDialogText: document.getElementById("delete-dialog-text"),

  assignDialog: document.getElementById("assign-dialog"),
  assignForm: document.getElementById("assign-form"),
  assignUserId: document.getElementById("assign-user-id"),
  assignUserSummary: document.getElementById("assign-user-summary"),
  assignTenant: document.getElementById("assign-tenant"),
  assignRole: document.getElementById("assign-role"),

  toastRegion: document.getElementById("toast-region"),
  liveAnnouncer: document.getElementById("live-announcer"),
};

// ---------------------------------------------------------------------------
// Validation & Accessibility Sync (:user-invalid + aria-invalid)
// ---------------------------------------------------------------------------
function initAccessibleValidation() {
  const flagged = new WeakSet();
  const linkError = (input, shown) => {
    const errorId = input.dataset?.error;
    if (!errorId) return;
    const ids = (input.getAttribute("aria-describedby") || "")
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) input.setAttribute("aria-describedby", ids.join(" "));
    else input.removeAttribute("aria-describedby");
  };

  const syncAria = (input) => {
    if (!input.matches?.("input, select, textarea")) return;
    const supportsUserInvalid = CSS.supports("selector(:user-invalid)");
    const invalid = supportsUserInvalid
      ? input.matches(":user-invalid")
      : input.classList.contains("user-invalid-fallback");
    if (invalid) {
      input.setAttribute("aria-invalid", "true");
      linkError(input, true);
      flagged.add(input);
    } else if (flagged.has(input) || input.getAttribute("aria-invalid") !== "true") {
      input.setAttribute("aria-invalid", "false");
      linkError(input, false);
      flagged.delete(input);
    }
  };

  document.querySelectorAll("input, select, textarea").forEach(syncAria);
  document.addEventListener("blur", (e) => {
    if (!CSS.supports("selector(:user-invalid)") && e.target.checkValidity) {
      e.target.classList.toggle("user-invalid-fallback", !e.target.validity.valid);
    }
    syncAria(e.target);
  }, true);
  document.addEventListener("input", (e) => {
    if (!CSS.supports("selector(:user-invalid)") && e.target.checkValidity && e.target.classList.contains("user-invalid-fallback")) {
      e.target.classList.toggle("user-invalid-fallback", !e.target.validity.valid);
    }
    if (e.target.hasAttribute("aria-invalid")) syncAria(e.target);
  });
  document.addEventListener("invalid", (e) => {
    if (!CSS.supports("selector(:user-invalid)")) {
      e.target.classList.add("user-invalid-fallback");
    }
    syncAria(e.target);
  }, true);
  document.addEventListener("reset", (e) => {
    setTimeout(() => {
      [...(e.target.elements || [])].forEach((ctrl) => {
        ctrl.classList?.remove("user-invalid-fallback");
        syncAria(ctrl);
      });
    });
  }, true);
}

// ---------------------------------------------------------------------------
// Toast Notifications
// ---------------------------------------------------------------------------
function showToast(message, type = "info") {
  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.setAttribute("popover", "manual");

  const text = document.createElement("span");
  text.textContent = message;

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-ghost btn-sm";
  closeBtn.textContent = "Close";
  closeBtn.addEventListener("click", () => {
    try { toast.hidePopover?.(); } catch {}
    toast.remove();
  });

  toast.append(text, closeBtn);
  el.toastRegion.append(toast);
  try {
    toast.showPopover?.();
  } catch {
    // Fallback when popover API is unavailable
  }

  if (typeof navigator.ariaNotify === "function") {
    navigator.ariaNotify(message);
  } else {
    el.liveAnnouncer.textContent = message;
  }

  setTimeout(() => {
    if (!toast.contains(document.activeElement)) {
      try { toast.hidePopover?.(); } catch {}
      toast.remove();
    }
  }, 5000);
}

// ---------------------------------------------------------------------------
// API Helper
// ---------------------------------------------------------------------------
async function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  const token = localStorage.getItem(TOKEN_KEY);
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(path, { ...options, headers });
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    if (data?.detail) {
      detail = Array.isArray(data.detail)
        ? data.detail.map((d) => `${d.loc?.slice(-1)[0] || "field"}: ${d.msg}`).join("; ")
        : String(data.detail);
    }
    const err = new Error(detail);
    err.status = response.status;
    throw err;
  }
  return data;
}

function setBanner(node, message) {
  if (!message) {
    node.hidden = true;
    node.textContent = "";
  } else {
    node.hidden = false;
    node.textContent = message;
  }
}

// ---------------------------------------------------------------------------
// Initialization & Meta
// ---------------------------------------------------------------------------
async function loadMetaAndHealth() {
  try {
    const meta = await apiFetch("/api/meta");
    state.mode = meta.mode;
    el.modeBadge.textContent = meta.label;
    el.modeBadge.className = `badge ${meta.mode === "secure" ? "badge-secure" : "badge-vulnerable"}`;
    el.modeDescription.textContent = meta.description;
  } catch {
    el.modeBadge.textContent = "API Unavailable";
  }

  try {
    const health = await apiFetch("/api/health");
    el.dbBadge.textContent = `PostgreSQL: ${health.database}`;
    el.dbBadge.className = "badge badge-secure";
  } catch {
    el.dbBadge.textContent = "PostgreSQL: disconnected";
    el.dbBadge.className = "badge badge-vulnerable";
  }
}

async function loadPublicTenants() {
  try {
    state.tenants = await apiFetch("/api/tenants/public");
    populateTenantSelects();
  } catch {
    state.tenants = [];
  }
}

function populateTenantSelects() {
  const selects = [el.regTenant, el.assignTenant];
  for (const select of selects) {
    const prev = select.value;
    select.textContent = "";
    for (const t of state.tenants) {
      const opt = document.createElement("option");
      opt.value = String(t.id);
      opt.textContent = `${t.college_name} (${t.code})`;
      select.append(opt);
    }
    if (prev) select.value = prev;
  }

  el.vulnTenantFilter.textContent = "";
  const defaultOpt = document.createElement("option");
  defaultOpt.value = "";
  defaultOpt.textContent = "My College";
  el.vulnTenantFilter.append(defaultOpt);
  for (const t of state.tenants) {
    const opt = document.createElement("option");
    opt.value = String(t.id);
    opt.textContent = `${t.college_name} (ID ${t.id})`;
    el.vulnTenantFilter.append(opt);
  }
}

// ---------------------------------------------------------------------------
// Auth & Session Management
// ---------------------------------------------------------------------------
function setupPasswordToggle(buttonId, inputId) {
  const btn = document.getElementById(buttonId);
  const input = document.getElementById(inputId);
  btn.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.setAttribute("aria-pressed", String(show));
    btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
    btn.textContent = show ? "Hide" : "Show";
  });
}

function switchAuthTab(tab) {
  const isLogin = tab === "login";
  el.tabLogin.classList.toggle("is-active", isLogin);
  el.tabRegister.classList.toggle("is-active", !isLogin);
  el.tabLogin.setAttribute("aria-selected", String(isLogin));
  el.tabRegister.setAttribute("aria-selected", String(!isLogin));
  el.panelLogin.hidden = !isLogin;
  el.panelRegister.hidden = isLogin;
}

async function restoreSession() {
  const token = localStorage.getItem(TOKEN_KEY);
  if (!token) {
    showAuthView();
    return;
  }
  try {
    state.user = await apiFetch("/api/auth/me");
    showAppView();
  } catch {
    localStorage.removeItem(TOKEN_KEY);
    state.user = null;
    showAuthView();
  }
}

function showAuthView() {
  el.authView.hidden = false;
  el.appView.hidden = true;
  el.sessionPill.hidden = true;
}

function showAppView() {
  const u = state.user;
  el.authView.hidden = true;
  el.appView.hidden = false;
  el.sessionPill.hidden = false;
  el.sessionUserLabel.textContent = `${u.full_name} (@${u.username})`;
  el.sessionRoleBadge.textContent = u.role;
  el.sessionTenantBadge.textContent = u.college_name;

  // Show Add Student button for Admin (or everyone in vulnerable mode to demonstrate lack of UI/API gate)
  el.addStudentBtn.hidden = state.mode === "secure" && u.role !== "Admin";
  el.vulnTenantFilterWrap.hidden = state.mode !== "vulnerable";
  el.dashboardViewSelect.value = "auto";

  switchSection("dashboard");
}

function switchSection(name) {
  el.navButtons.forEach((btn) => {
    btn.classList.toggle("is-active", btn.dataset.section === name);
  });
  Object.entries(el.sections).forEach(([key, sec]) => {
    sec.hidden = key !== name;
  });

  if (name === "dashboard") loadDashboard();
  if (name === "students") loadStudents();
  if (name === "tenants") loadTenantsAndUsers();
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------
async function loadDashboard() {
  setBanner(el.dashboardError, "");
  el.dashboardCards.textContent = "";
  el.dashboardDetail.textContent = "";

  const chosen = el.dashboardViewSelect.value;
  const roleKey = chosen === "auto" ? state.user.role.toLowerCase() : chosen;
  el.dashboardSubheading.textContent = `${state.user.college_name} · Signed in as ${state.user.role}`;

  try {
    const data = await apiFetch(`/api/dashboard/${roleKey}`);
    const cards = [];
    if (data.dashboard === "admin") {
      cards.push(
        ["College", data.tenant.college_name],
        ["Total Students", String(data.stats.total_students)],
        ["Teaching Staff", String(data.stats.total_teachers)],
        ["Average GPA", String(data.stats.average_gpa)]
      );
    } else if (data.dashboard === "teacher") {
      cards.push(
        ["College", data.tenant.college_name],
        ["College Students", String(data.stats.college_students)],
        ["Assigned to You", String(data.stats.assigned_students)]
      );
    } else {
      const rec = data.student_record;
      cards.push(
        ["College", data.tenant.college_name],
        ["Roll Number", rec ? rec.roll_number : "Not linked"],
        ["Department", rec ? rec.department : "—"],
        ["GPA", rec ? String(rec.gpa) : "—"]
      );
    }

    for (const [label, value] of cards) {
      const card = document.createElement("div");
      card.className = "stat-card";
      const lbl = document.createElement("p");
      lbl.className = "stat-label";
      lbl.textContent = label;
      const val = document.createElement("p");
      val.className = "stat-value";
      val.textContent = value;
      card.append(lbl, val);
      el.dashboardCards.append(card);
    }

    const heading = document.createElement("h3");
    heading.textContent = `${data.dashboard.toUpperCase()} Workspace Summary`;
    const body = document.createElement("p");
    body.className = "muted";
    if (data.dashboard === "student" && data.student_record) {
      body.textContent = `Student: ${data.student_record.full_name} · Year ${data.student_record.year} · Assigned Teacher: ${data.student_record.assigned_teacher_name || "Unassigned"} · Notes: ${data.student_record.notes || "None"}`;
    } else {
      body.textContent = `Active tenant scope: ${data.tenant.college_name} (${data.tenant.code}). Use Student Management to inspect or update records.`;
    }
    el.dashboardDetail.append(heading, body);
  } catch (err) {
    setBanner(el.dashboardError, err.message);
  }
}

// ---------------------------------------------------------------------------
// Student Management
// ---------------------------------------------------------------------------
async function loadTeachers() {
  try {
    state.teachers = await apiFetch("/api/teachers");
  } catch {
    state.teachers = [];
  }
  el.stuTeacher.textContent = "";
  const noneOpt = document.createElement("option");
  noneOpt.value = "";
  noneOpt.textContent = "Unassigned";
  el.stuTeacher.append(noneOpt);
  for (const t of state.teachers) {
    const opt = document.createElement("option");
    opt.value = String(t.id);
    opt.textContent = `${t.full_name} (@${t.username})`;
    el.stuTeacher.append(opt);
  }
}

async function loadStudents() {
  setBanner(el.studentsError, "");
  const params = new URLSearchParams();
  const q = el.studentSearchInput.value.trim();
  if (q) params.set("q", q);
  if (state.mode === "vulnerable" && el.vulnTenantFilter.value) {
    params.set("tenant_id", el.vulnTenantFilter.value);
  }

  try {
    const query = params.toString() ? `?${params.toString()}` : "";
    state.students = await apiFetch(`/api/students${query}`);
    renderStudentsTable();
  } catch (err) {
    state.students = [];
    renderStudentsTable();
    setBanner(el.studentsError, err.message);
  }
}

function renderStudentsTable() {
  el.studentsTbody.textContent = "";
  el.studentsEmpty.hidden = state.students.length > 0;

  for (const s of state.students) {
    const tr = document.createElement("tr");

    const th = document.createElement("th");
    th.scope = "row";
    th.textContent = s.roll_number;

    const tdName = document.createElement("td");
    tdName.textContent = `${s.full_name} (${s.email})`;

    const tdCollege = document.createElement("td");
    tdCollege.textContent = s.college_name;

    const tdDept = document.createElement("td");
    tdDept.textContent = s.department;

    const tdYear = document.createElement("td");
    tdYear.textContent = String(s.year);

    const tdGpa = document.createElement("td");
    tdGpa.textContent = Number(s.gpa).toFixed(2);

    const tdTeacher = document.createElement("td");
    tdTeacher.textContent = s.assigned_teacher_name || "Unassigned";

    const tdVersion = document.createElement("td");
    tdVersion.textContent = `v${s.version}`;

    const tdActions = document.createElement("td");
    const actionWrap = document.createElement("div");
    actionWrap.className = "row-actions";

    const canEdit =
      state.mode === "vulnerable" ||
      state.user.role === "Admin" ||
      (state.user.role === "Teacher" && s.assigned_teacher_id === state.user.id);
    const canDelete = state.mode === "vulnerable" || state.user.role === "Admin";

    if (canEdit) {
      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-secondary btn-sm";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => openStudentDialog(s));
      actionWrap.append(editBtn);
    }

    if (canDelete) {
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => openDeleteDialog(s));
      actionWrap.append(delBtn);
    }

    if (!canEdit && !canDelete) {
      const viewOnly = document.createElement("span");
      viewOnly.className = "muted";
      viewOnly.textContent = "Read only";
      actionWrap.append(viewOnly);
    }

    tdActions.append(actionWrap);
    tr.append(th, tdName, tdCollege, tdDept, tdYear, tdGpa, tdTeacher, tdVersion, tdActions);
    el.studentsTbody.append(tr);
  }
}

async function openStudentDialog(student = null) {
  setBanner(el.studentDialogError, "");
  await loadTeachers();
  el.studentForm.reset();

  if (student) {
    el.studentDialogTitle.textContent = `Edit Student (${student.roll_number})`;
    el.studentIdField.value = String(student.id);
    el.studentVersionField.value = String(student.version);
    el.stuRoll.value = student.roll_number;
    el.stuRoll.readOnly = true;
    el.stuName.value = student.full_name;
    el.stuEmail.value = student.email;
    el.stuDept.value = student.department;
    el.stuYear.value = String(student.year);
    el.stuGpa.value = String(student.gpa);
    el.stuPhone.value = student.phone || "";
    el.stuTeacher.value = student.assigned_teacher_id ? String(student.assigned_teacher_id) : "";
    el.stuNotes.value = student.notes || "";
    el.stuTeacher.disabled = state.mode === "secure" && state.user.role !== "Admin";
  } else {
    el.studentDialogTitle.textContent = "Add New Student";
    el.studentIdField.value = "";
    el.studentVersionField.value = "1";
    el.stuRoll.readOnly = false;
    el.stuTeacher.disabled = false;
  }

  el.studentDialog.showModal();
}

function openDeleteDialog(student) {
  state.pendingDeleteId = student.id;
  el.deleteDialogText.textContent = `Delete ${student.full_name} (${student.roll_number}) from ${student.college_name}?`;
  el.deleteDialog.showModal();
}

// ---------------------------------------------------------------------------
// Tenant & User Management
// ---------------------------------------------------------------------------
async function loadTenantsAndUsers() {
  setBanner(el.tenantsError, "");
  el.tenantsList.textContent = "";
  el.usersTbody.textContent = "";

  try {
    const tenants = await apiFetch("/api/tenants");
    state.tenants = tenants;
    populateTenantSelects();

    for (const t of tenants) {
      const li = document.createElement("li");
      li.className = "org-item";
      const strong = document.createElement("strong");
      strong.textContent = t.college_name;
      const codeBadge = document.createElement("span");
      codeBadge.className = "badge badge-tenant";
      codeBadge.textContent = `${t.code} · ID ${t.id}`;
      li.append(strong, codeBadge);
      el.tenantsList.append(li);
    }

    const users = await apiFetch("/api/users");
    el.usersEmpty.hidden = users.length > 0;
    for (const u of users) {
      const tr = document.createElement("tr");
      const th = document.createElement("th");
      th.scope = "row";
      th.textContent = `${u.full_name} (@${u.username})`;

      const tdRole = document.createElement("td");
      tdRole.textContent = u.role;

      const tdOrg = document.createElement("td");
      tdOrg.textContent = u.college_name;

      const tdAct = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm";
      btn.textContent = "Assign";
      btn.addEventListener("click", () => openAssignDialog(u));
      tdAct.append(btn);

      tr.append(th, tdRole, tdOrg, tdAct);
      el.usersTbody.append(tr);
    }
  } catch (err) {
    setBanner(el.tenantsError, err.message);
    el.usersEmpty.hidden = false;
  }
}

function openAssignDialog(user) {
  el.assignUserId.value = String(user.id);
  el.assignUserSummary.textContent = `User: ${user.full_name} (@${user.username}) · Currently ${user.role} at ${user.college_name}`;
  el.assignTenant.value = String(user.tenant_id);
  el.assignRole.value = user.role;
  el.assignDialog.showModal();
}

// ---------------------------------------------------------------------------
// Event Wiring
// ---------------------------------------------------------------------------
function wireEvents() {
  setupPasswordToggle("toggle-login-password", "login-password");
  setupPasswordToggle("toggle-reg-password", "reg-password");

  el.tabLogin.addEventListener("click", () => switchAuthTab("login"));
  el.tabRegister.addEventListener("click", () => switchAuthTab("register"));

  document.querySelectorAll(".demo-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      switchAuthTab("login");
      el.loginUsername.value = chip.dataset.username;
      el.loginPassword.value = "Password@123";
      el.loginUsername.focus();
    });
  });

  el.loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    setBanner(el.loginErrorBanner, "");
    if (!el.loginForm.checkValidity()) {
      el.loginForm.querySelector(":invalid")?.focus();
      return;
    }

    el.loginSubmitBtn.disabled = true;
    try {
      const data = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username: el.loginUsername.value,
          password: el.loginPassword.value,
        }),
      });
      localStorage.setItem(TOKEN_KEY, data.access_token);
      state.user = data.user;
      showToast(`Signed in as ${data.user.full_name} (${data.user.college_name})`, "success");
      showAppView();
    } catch (err) {
      setBanner(el.loginErrorBanner, err.message);
    } finally {
      el.loginSubmitBtn.disabled = false;
    }
  });

  el.registerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    setBanner(el.registerErrorBanner, "");
    // In vulnerable mode, allow testing malformed inputs against the backend
    if (state.mode === "secure" && !el.registerForm.checkValidity()) {
      el.registerForm.querySelector(":invalid")?.focus();
      return;
    }

    el.registerSubmitBtn.disabled = true;
    const formData = new FormData(el.registerForm);
    try {
      await apiFetch("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          full_name: String(formData.get("full_name") || ""),
          username: String(formData.get("username") || ""),
          email: String(formData.get("email") || ""),
          password: String(formData.get("password") || ""),
          tenant_id: Number(formData.get("tenant_id")),
          role: String(formData.get("role") || "Student"),
        }),
      });
      showToast("Account created! You can now sign in.", "success");
      el.loginUsername.value = String(formData.get("username") || "");
      el.registerForm.reset();
      switchAuthTab("login");
    } catch (err) {
      setBanner(el.registerErrorBanner, err.message);
    } finally {
      el.registerSubmitBtn.disabled = false;
    }
  });

  el.logoutBtn.addEventListener("click", async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // Clear local session even if already expired
    }
    localStorage.removeItem(TOKEN_KEY);
    state.user = null;
    showToast("Logged out successfully.", "info");
    showAuthView();
  });

  el.navButtons.forEach((btn) => {
    btn.addEventListener("click", () => switchSection(btn.dataset.section));
  });

  el.dashboardViewSelect.addEventListener("change", loadDashboard);
  el.refreshDashboardBtn.addEventListener("click", loadDashboard);

  el.addStudentBtn.addEventListener("click", () => openStudentDialog(null));
  el.studentSearchForm.addEventListener("submit", (e) => {
    e.preventDefault();
    loadStudents();
  });
  el.clearSearchBtn.addEventListener("click", () => {
    el.studentSearchInput.value = "";
    el.vulnTenantFilter.value = "";
    loadStudents();
  });
  el.vulnTenantFilter.addEventListener("change", loadStudents);

  document.getElementById("student-dialog-close").addEventListener("click", () => el.studentDialog.close());
  document.getElementById("student-dialog-cancel").addEventListener("click", () => el.studentDialog.close());

  el.studentForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    setBanner(el.studentDialogError, "");
    if (state.mode === "secure" && !el.studentForm.checkValidity()) {
      el.studentForm.querySelector(":invalid")?.focus();
      return;
    }

    const sid = el.studentIdField.value;
    const teacherVal = el.stuTeacher.value ? Number(el.stuTeacher.value) : null;
    const basePayload = {
      full_name: el.stuName.value,
      email: el.stuEmail.value,
      department: el.stuDept.value,
      year: Number(el.stuYear.value),
      gpa: Number(el.stuGpa.value),
      phone: el.stuPhone.value,
      notes: el.stuNotes.value,
      assigned_teacher_id: teacherVal,
    };

    try {
      if (sid) {
        await apiFetch(`/api/students/${sid}`, {
          method: "PUT",
          body: JSON.stringify({
            ...basePayload,
            version: Number(el.studentVersionField.value),
          }),
        });
        showToast("Student record updated.", "success");
      } else {
        await apiFetch("/api/students", {
          method: "POST",
          body: JSON.stringify({
            ...basePayload,
            roll_number: el.stuRoll.value,
          }),
        });
        showToast("Student record added.", "success");
      }
      el.studentDialog.close();
      loadStudents();
    } catch (err) {
      setBanner(el.studentDialogError, err.message);
    }
  });

  el.deleteDialog.addEventListener("close", async () => {
    const choice = el.deleteDialog.returnValue;
    el.deleteDialog.returnValue = "";
    if (choice === "delete" && state.pendingDeleteId !== null) {
      try {
        await apiFetch(`/api/students/${state.pendingDeleteId}`, { method: "DELETE" });
        showToast("Student record deleted.", "success");
        loadStudents();
      } catch (err) {
        showToast(err.message, "error");
      }
    }
    state.pendingDeleteId = null;
  });

  el.createTenantForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    setBanner(el.tenantsError, "");
    if (state.mode === "secure" && !el.createTenantForm.checkValidity()) {
      el.createTenantForm.querySelector(":invalid")?.focus();
      return;
    }
    const fd = new FormData(el.createTenantForm);
    try {
      await apiFetch("/api/tenants", {
        method: "POST",
        body: JSON.stringify({
          college_name: String(fd.get("college_name") || ""),
          code: String(fd.get("code") || ""),
        }),
      });
      showToast("College organization created.", "success");
      el.createTenantForm.reset();
      loadTenantsAndUsers();
    } catch (err) {
      setBanner(el.tenantsError, err.message);
    }
  });

  el.refreshTenantsBtn.addEventListener("click", loadTenantsAndUsers);
  document.getElementById("assign-dialog-close").addEventListener("click", () => el.assignDialog.close());
  document.getElementById("assign-dialog-cancel").addEventListener("click", () => el.assignDialog.close());

  el.assignForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const uid = el.assignUserId.value;
    try {
      await apiFetch(`/api/users/${uid}/assign`, {
        method: "PUT",
        body: JSON.stringify({
          tenant_id: Number(el.assignTenant.value),
          role: el.assignRole.value,
        }),
      });
      el.assignDialog.close();
      showToast("User assignment updated.", "success");
      loadTenantsAndUsers();
    } catch (err) {
      showToast(err.message, "error");
    }
  });
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------
(async function boot() {
  initAccessibleValidation();
  wireEvents();
  await loadMetaAndHealth();
  await loadPublicTenants();
  await restoreSession();
})();
