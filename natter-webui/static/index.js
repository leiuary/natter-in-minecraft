"use strict";

const csrfToken = document.querySelector('meta[name="csrf-token"]').content;
const unsafeMethods = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const connectionList = document.getElementById("connections-list");
const editModal = bootstrap.Modal.getOrCreateInstance(document.getElementById("editModal"));
const logModalElement = document.getElementById("logModal");
const logModal = bootstrap.Modal.getOrCreateInstance(logModalElement);
const changePasswordModal = bootstrap.Modal.getOrCreateInstance(document.getElementById("changePasswordModal"));
const advancedParameterKeys = new Set(["q", "s", "h", "i", "r", "U", "v", "e"]);
const LOG_REFRESH_INTERVAL_MS = 2000;
let connectionsCache = [];
let currentLogId = null;
let logRefreshTimer = null;
let logRefreshPending = false;

document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("create-connection-button").addEventListener("click", showCreateModal);
    document.getElementById("refresh-connections-button").addEventListener("click", loadConnections);
    document.getElementById("connection-form").addEventListener("submit", saveConnection);
    document.getElementById("change-password-form").addEventListener("submit", changePassword);
    document.getElementById("refresh-log-button").addEventListener("click", refreshLog);
    document.getElementById("param-target_os").addEventListener("change", toggleForwardingMethods);
    document.getElementById("param-b").addEventListener("blur", checkPortUsage);
    document.querySelectorAll("[data-parameter-view]").forEach(button => {
        button.addEventListener("click", () => setParameterView(button.dataset.parameterView));
    });
    document.getElementById("new-password").addEventListener("input", validatePasswordConfirmation);
    document.getElementById("confirm-new-password").addEventListener("input", validatePasswordConfirmation);
    connectionList.addEventListener("click", handleConnectionAction);
    logModalElement.addEventListener("shown.bs.modal", startLogAutoRefresh);
    logModalElement.addEventListener("hidden.bs.modal", () => {
        stopLogAutoRefresh();
        currentLogId = null;
    });
    setParameterView("simple");
    loadConnections();
    window.setInterval(() => {
        if (!document.hidden) loadConnections({ quiet: true });
    }, 10000);
});

async function apiFetch(url, options = {}) {
    const method = String(options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (unsafeMethods.has(method)) headers.set("X-CSRF-Token", csrfToken);
    const response = await fetch(url, { ...options, method, headers });
    if (response.status === 401) {
        window.location.assign("/login");
        throw new Error("登录已过期");
    }
    return response;
}

async function responseJson(response) {
    const contentType = response.headers.get("content-type") || "";
    if (!contentType.includes("application/json")) throw new Error("服务器返回了无法解析的响应");
    return response.json();
}

async function loadConnections(options = {}) {
    connectionList.setAttribute("aria-busy", "true");
    try {
        const response = await apiFetch("/api/connections");
        const result = await responseJson(response);
        if (!response.ok) throw new Error(result.error || "加载连接失败");
        if (!Array.isArray(result)) throw new Error("连接数据格式无效");
        connectionsCache = result;
        updateStats(result);
        renderConnections(result);
        setSystemStatus("正常", "success");
    } catch (error) {
        renderLoadError(error.message);
        setSystemStatus("需检查", "danger");
        if (!options.quiet) showAlert("danger", error.message || "加载连接失败");
    } finally {
        connectionList.setAttribute("aria-busy", "false");
    }
}

function updateStats(connections) {
    document.getElementById("total-connections").textContent = String(connections.filter(item => !item.is_auto_detected).length);
    document.getElementById("running-connections").textContent = String(connections.filter(item => item.status === "running").length);
    document.getElementById("auto-detected").textContent = String(connections.filter(item => item.is_auto_detected).length);
}

function setSystemStatus(label, tone) {
    const element = document.getElementById("system-status");
    element.textContent = label;
    element.classList.toggle("is-success", tone === "success");
    element.classList.toggle("text-danger", tone === "danger");
}

function renderConnections(connections) {
    connectionList.replaceChildren();
    if (connections.length === 0) {
        connectionList.append(createStateRow("bi-inbox", "暂无连接", "点击“新建连接”配置第一条 Natter 连接。"));
        return;
    }
    connections.forEach(connection => connectionList.append(createConnectionRow(connection)));
}

function renderLoadError(message) {
    connectionList.replaceChildren(createStateRow("bi-exclamation-triangle", "连接加载失败", message || "请稍后重试。"));
}

function createStateRow(iconClass, title, copy) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.className = "empty-state";
    const icon = document.createElement("div");
    icon.className = "empty-state-icon";
    const iconElement = document.createElement("i");
    iconElement.className = `bi ${iconClass}`;
    iconElement.setAttribute("aria-hidden", "true");
    icon.append(iconElement);
    const heading = document.createElement("p");
    heading.className = "empty-state-title";
    heading.textContent = title;
    const description = document.createElement("p");
    description.className = "empty-state-copy";
    description.textContent = copy;
    cell.append(icon, heading, description);
    row.append(cell);
    return row;
}

function createConnectionRow(connection) {
    const row = document.createElement("tr");

    const nameCell = createCell("名称");
    const nameLine = document.createElement("div");
    nameLine.className = "connection-name";
    const name = document.createElement("span");
    name.textContent = connection.name || "未命名连接";
    nameLine.append(name);
    if (connection.autostart) nameLine.append(createBadge("自动启动", "text-bg-primary"));
    if (connection.is_auto_detected) nameLine.append(createBadge("自动检测", "text-bg-warning"));
    const meta = document.createElement("div");
    meta.className = "connection-meta";
    meta.textContent = `PID ${connection.pid || "—"} · ID ${connection.id || "—"}`;
    nameCell.append(nameLine, meta);

    const commandCell = createCell("命令");
    const command = document.createElement("div");
    command.className = "command-text";
    command.textContent = connection.command || "—";
    command.title = connection.command || "";
    commandCell.append(command);

    const statusCell = createCell("状态");
    const status = document.createElement("span");
    const isRunning = connection.status === "running";
    status.className = `status-badge ${isRunning ? "status-running" : "status-stopped"}`;
    status.textContent = isRunning ? "运行中" : "已停止";
    statusCell.append(status);

    const dateCell = createCell("创建时间");
    dateCell.textContent = formatDate(connection.created_at);

    const actionCell = createCell("操作");
    actionCell.append(createActions(connection));

    row.append(nameCell, commandCell, statusCell, dateCell, actionCell);
    return row;
}

function createCell(label) {
    const cell = document.createElement("td");
    cell.dataset.label = label;
    return cell;
}

function createBadge(label, className) {
    const badge = document.createElement("span");
    badge.className = `badge ${className}`;
    badge.textContent = label;
    return badge;
}

function createActions(connection) {
    const group = document.createElement("div");
    group.className = "action-group";
    if (connection.is_auto_detected) {
        group.append(actionButton("stop-process", "停止", "bi-stop-circle", "btn-outline-danger", connection));
        return group;
    }
    if (connection.status === "running") {
        group.append(actionButton("stop", "停止", "bi-stop-circle", "btn-outline-danger", connection));
    } else {
        group.append(actionButton("start", "启动", "bi-play-circle", "btn-outline-success", connection));
        group.append(actionButton("edit", "编辑", "bi-pencil", "btn-outline-secondary", connection));
    }
    group.append(actionButton("log", "日志", "bi-journal-text", "btn-outline-primary", connection));
    group.append(actionButton("delete", "删除", "bi-trash", "btn-outline-danger", connection));
    return group;
}

function actionButton(action, label, iconClass, buttonClass, connection) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `btn btn-sm ${buttonClass}`;
    button.dataset.action = action;
    if (connection.id !== null && connection.id !== undefined) button.dataset.id = String(connection.id);
    if (connection.pid) button.dataset.pid = String(connection.pid);
    if (connection.process_create_time) button.dataset.createTime = String(connection.process_create_time);
    const icon = document.createElement("i");
    icon.className = `bi ${iconClass}`;
    icon.setAttribute("aria-hidden", "true");
    button.append(icon, document.createTextNode(label));
    return button;
}

function formatDate(value) {
    if (!value) return "未知";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "未知" : date.toLocaleString("zh-CN");
}

function showCreateModal() {
    document.getElementById("modal-title").textContent = "新建 Natter 连接";
    document.getElementById("connection-id").value = "";
    document.getElementById("connection-name").value = "";
    document.getElementById("autostart-switch").checked = false;
    document.getElementById("connection-command").value = "";
    clearParamsForm();
    document.getElementById("param-target_os").value = "linux";
    setParameterView("simple");
    bootstrap.Tab.getOrCreateInstance(document.getElementById("params-mode-tab")).show();
    toggleForwardingMethods();
    editModal.show();
}

function showEditModal(connectionId) {
    const connection = connectionsCache.find(item => item.id === connectionId);
    if (!connection) {
        showAlert("warning", "连接已发生变化，请刷新后重试。");
        return;
    }
    document.getElementById("modal-title").textContent = `编辑连接 · ${connection.name}`;
    document.getElementById("connection-id").value = String(connection.id);
    document.getElementById("connection-name").value = connection.name || "";
    document.getElementById("autostart-switch").checked = Boolean(connection.autostart);
    document.getElementById("connection-command").value = connection.command || "";
    if (connection.params) {
        try {
            const params = JSON.parse(connection.params);
            fillParamsForm(params);
            document.getElementById("param-target_os").value = params.target_os || "linux";
            setParameterView(hasAdvancedParameters(params) ? "full" : "simple");
            bootstrap.Tab.getOrCreateInstance(document.getElementById("params-mode-tab")).show();
        } catch (error) {
            showAlert("danger", "连接参数已损坏，已切换到命令模式。");
            clearParamsForm();
            bootstrap.Tab.getOrCreateInstance(document.getElementById("direct-mode-tab")).show();
        }
    } else {
        clearParamsForm();
        bootstrap.Tab.getOrCreateInstance(document.getElementById("direct-mode-tab")).show();
    }
    toggleForwardingMethods();
    editModal.show();
}

function clearParamsForm() {
    document.querySelectorAll('#params-mode input[type="checkbox"]').forEach(element => { element.checked = false; });
    document.querySelectorAll('#params-mode input[type="text"], #params-mode input[type="number"], #params-mode textarea').forEach(element => { element.value = ""; });
    document.getElementById("param-m").value = "";
    document.getElementById("port-usage-feedback").replaceChildren();
}

function fillParamsForm(params) {
    clearParamsForm();
    Object.entries(params || {}).forEach(([key, value]) => {
        const element = document.getElementById(`param-${key}`);
        if (!element) return;
        if (element.type === "checkbox") element.checked = Boolean(value);
        else if (key === "s" && Array.isArray(value)) element.value = value.join("\n");
        else element.value = String(value);
    });
}

function collectParams() {
    const params = {};
    document.querySelectorAll("#params-mode input, #params-mode select, #params-mode textarea").forEach(element => {
        const key = element.id.replace("param-", "");
        if (element.type === "checkbox") {
            if (element.checked) params[key] = true;
        } else if (key === "s") {
            const servers = element.value.split(/[\n,]+/).map(value => value.trim()).filter(Boolean);
            if (servers.length) params[key] = servers;
        } else if (element.value !== "") {
            params[key] = element.value;
        }
    });
    return params;
}

async function saveConnection(event) {
    event.preventDefault();
    const form = event.currentTarget;
    if (!form.reportValidity()) return;
    const connectionId = document.getElementById("connection-id").value;
    const directMode = document.getElementById("direct-mode-tab").classList.contains("active");
    const command = directMode ? document.getElementById("connection-command").value.trim() : null;
    if (directMode && !command) {
        showAlert("warning", "命令模式下必须填写命令。");
        return;
    }
    const payload = {
        name: document.getElementById("connection-name").value.trim(),
        autostart: document.getElementById("autostart-switch").checked,
        command,
        params: directMode ? null : collectParams()
    };
    const button = document.getElementById("save-connection-button");
    await withBusyButton(button, "保存中…", async () => {
        try {
            const response = await apiFetch(connectionId ? `/api/connections/${connectionId}` : "/api/connections", {
                method: connectionId ? "PUT" : "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            });
            const result = await responseJson(response);
            if (!response.ok) throw new Error(result.error || "保存失败");
            editModal.hide();
            showAlert("success", result.message || "连接已保存");
            await loadConnections({ quiet: true });
        } catch (error) {
            showAlert("danger", error.message || "保存失败");
        }
    });
}

async function handleConnectionAction(event) {
    const button = event.target.closest("button[data-action]");
    if (!button) return;
    const action = button.dataset.action;
    const id = Number(button.dataset.id);
    if (action === "edit") return showEditModal(id);
    if (action === "log") return showLog(id);
    if (action === "delete") return deleteConnection(id, button);
    if (action === "start") return connectionOperation(id, "start", button);
    if (action === "stop") return connectionOperation(id, "stop", button);
    if (action === "stop-process") return stopProcess(Number(button.dataset.pid), Number(button.dataset.createTime), button);
}

async function connectionOperation(id, operation, button) {
    const label = operation === "start" ? "启动中…" : "停止中…";
    await withBusyButton(button, label, async () => {
        try {
            const response = await apiFetch(`/api/connections/${id}/${operation}`, { method: "POST" });
            const result = await responseJson(response);
            if (!response.ok) throw new Error(result.message || result.error || "操作失败");
            showAlert("success", result.message || "操作成功");
            await loadConnections({ quiet: true });
        } catch (error) {
            showAlert("danger", error.message || "操作失败");
        }
    });
}

async function stopProcess(pid, createTime, button) {
    if (!window.confirm(`确定停止手动 Natter 进程 ${pid} 吗？`)) return;
    await withBusyButton(button, "停止中…", async () => {
        try {
            const response = await apiFetch(`/api/processes/${pid}/stop`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ create_time: createTime })
            });
            const result = await responseJson(response);
            if (!response.ok) throw new Error(result.message || "停止失败");
            showAlert("success", result.message);
            await loadConnections({ quiet: true });
        } catch (error) {
            showAlert("danger", error.message || "停止失败");
        }
    });
}

async function deleteConnection(id, button) {
    if (!window.confirm("确定删除这个连接吗？此操作不可恢复。")) return;
    await withBusyButton(button, "删除中…", async () => {
        try {
            const response = await apiFetch(`/api/connections/${id}`, { method: "DELETE" });
            const result = await responseJson(response);
            if (!response.ok) throw new Error(result.error || "删除失败");
            showAlert("success", "连接已删除");
            await loadConnections({ quiet: true });
        } catch (error) {
            showAlert("danger", error.message || "删除失败");
        }
    });
}

function showLog(id) {
    const connection = connectionsCache.find(item => item.id === id);
    currentLogId = id;
    document.getElementById("logModalTitle").textContent = `运行日志 · ${connection ? connection.name : "连接"}`;
    document.getElementById("log-content").textContent = "正在加载日志…";
    logModal.show();
    refreshLog();
}

function startLogAutoRefresh() {
    stopLogAutoRefresh();
    logRefreshTimer = window.setInterval(() => {
        if (!document.hidden) refreshLog({ quiet: true });
    }, LOG_REFRESH_INTERVAL_MS);
}

function stopLogAutoRefresh() {
    if (logRefreshTimer !== null) window.clearInterval(logRefreshTimer);
    logRefreshTimer = null;
}

async function refreshLog(options = {}) {
    if (!currentLogId || logRefreshPending) return;
    const requestedLogId = currentLogId;
    const button = document.getElementById("refresh-log-button");
    const logContent = document.getElementById("log-content");
    const loadLog = async () => {
        try {
            const response = await apiFetch(`/api/connections/${requestedLogId}/log`);
            const result = await responseJson(response);
            if (currentLogId !== requestedLogId) return;
            const followsTail = logContent.scrollHeight - logContent.scrollTop - logContent.clientHeight < 40;
            logContent.textContent = response.ok ? (result.log || "日志为空。") : `获取日志失败：${result.error || "未知错误"}`;
            if (followsTail) logContent.scrollTop = logContent.scrollHeight;
        } catch (error) {
            if (currentLogId === requestedLogId) logContent.textContent = `获取日志失败：${error.message}`;
        }
    };

    logRefreshPending = true;
    try {
        if (options.quiet) await loadLog();
        else await withBusyButton(button, "加载中…", loadLog);
    } finally {
        logRefreshPending = false;
    }
}

async function checkPortUsage() {
    const input = document.getElementById("param-b");
    const feedback = document.getElementById("port-usage-feedback");
    feedback.replaceChildren();
    if (!input.value) return;
    const port = Number(input.value);
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
        appendFeedback(feedback, "danger", "端口必须在 0 到 65535 之间。");
        return;
    }
    if (port === 0) {
        appendFeedback(feedback, "info", "端口 0 表示由系统自动分配，无需检查占用。");
        return;
    }
    const protocol = document.getElementById("param-u").checked ? "udp" : "tcp";
    const protocolLabel = protocol.toUpperCase();
    try {
        const response = await apiFetch(`/api/port/${port}/processes?protocol=${protocol}`);
        const result = await responseJson(response);
        if (!response.ok) throw new Error(result.error || "无法检查端口");
        if (result.length === 0) {
            appendFeedback(feedback, "success", `${protocolLabel} 端口 ${port} 当前可用。`);
            return;
        }
        appendFeedback(feedback, "danger", `${protocolLabel} 端口 ${port} 已被 ${result.length} 个进程占用：`);
        const list = document.createElement("ul");
        list.className = "mb-0 mt-1 ps-4";
        result.forEach(process => {
            const item = document.createElement("li");
            item.textContent = `PID ${process.pid} · ${process.name} · ${process.username}`;
            list.append(item);
        });
        feedback.append(list);
    } catch (error) {
        appendFeedback(feedback, "warning", error.message || "检查端口时出错。");
    }
}

function appendFeedback(container, tone, message) {
    const element = document.createElement("div");
    element.className = `text-${tone}`;
    element.textContent = message;
    container.append(element);
}

function toggleForwardingMethods() {
    const linux = document.getElementById("param-target_os").value === "linux";
    document.querySelectorAll("#param-m .linux-only").forEach(option => { option.hidden = !linux; });
    const select = document.getElementById("param-m");
    if (select.selectedOptions.length && select.selectedOptions[0].hidden) select.value = "";
}

function hasAdvancedParameters(params) {
    return Object.entries(params || {}).some(([key, value]) => {
        if (!advancedParameterKeys.has(key)) return false;
        if (Array.isArray(value)) return value.length > 0;
        return value !== null && value !== "" && value !== false;
    });
}

function setParameterView(view) {
    const full = view === "full";
    document.querySelectorAll("[data-parameter-level='advanced']").forEach(element => {
        element.hidden = !full;
    });
    document.querySelectorAll("[data-parameter-view]").forEach(button => {
        const active = button.dataset.parameterView === (full ? "full" : "simple");
        button.classList.toggle("active", active);
        button.setAttribute("aria-pressed", String(active));
    });
    document.getElementById("parameter-view-help").textContent = full
        ? "显示 natter.py 支持的全部运行参数。"
        : "显示建立连接最常用的参数。";
}

function validatePasswordConfirmation() {
    const password = document.getElementById("new-password");
    const confirmation = document.getElementById("confirm-new-password");
    confirmation.setCustomValidity(password.value === confirmation.value ? "" : "两次输入的密码不一致。");
}

async function changePassword(event) {
    event.preventDefault();
    validatePasswordConfirmation();
    if (!event.currentTarget.reportValidity()) return;
    const button = document.getElementById("change-password-button");
    await withBusyButton(button, "保存中…", async () => {
        try {
            const response = await apiFetch("/api/change-password", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    old_password: document.getElementById("old-password").value,
                    new_password: document.getElementById("new-password").value
                })
            });
            const result = await responseJson(response);
            if (!response.ok) throw new Error(result.message || "密码修改失败");
            changePasswordModal.hide();
            showAlert("success", result.message);
            window.setTimeout(() => window.location.assign("/login"), 900);
        } catch (error) {
            showAlert("danger", error.message || "密码修改失败");
        }
    });
}

async function withBusyButton(button, busyLabel, callback) {
    const originalNodes = Array.from(button.childNodes).map(node => node.cloneNode(true));
    button.disabled = true;
    button.replaceChildren();
    const spinner = document.createElement("span");
    spinner.className = "spinner-border spinner-border-sm";
    spinner.setAttribute("aria-hidden", "true");
    button.append(spinner, document.createTextNode(busyLabel));
    try {
        await callback();
    } finally {
        button.replaceChildren(...originalNodes);
        button.disabled = false;
    }
}

function showAlert(type, message) {
    const tones = new Set(["success", "danger", "warning", "info"]);
    const tone = tones.has(type) ? type : "info";
    const region = document.getElementById("alert-region");
    region.replaceChildren();
    const alert = document.createElement("div");
    alert.className = `alert alert-${tone} alert-dismissible fade show custom-alert`;
    alert.role = "alert";
    const text = document.createElement("span");
    text.textContent = String(message || "操作完成");
    const close = document.createElement("button");
    close.type = "button";
    close.className = "btn-close";
    close.dataset.bsDismiss = "alert";
    close.setAttribute("aria-label", "关闭");
    alert.append(text, close);
    region.append(alert);
    window.setTimeout(() => bootstrap.Alert.getOrCreateInstance(alert).close(), 5000);
}
