/* 前端交互：统一走 /api 接口，写操作带 CSRF Token。 */
(function () {
  "use strict";

  function csrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function api(method, url, body) {
    var headers = { "X-CSRF-Token": csrfToken() };
    var options = { method: method, headers: headers, credentials: "same-origin" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    return fetch(url, options).then(function (response) {
      if (response.status === 204) return { ok: true, status: 204, data: null };
      return response.json().then(function (data) {
        return { ok: response.ok, status: response.status, data: data };
      });
    });
  }

  // ---- 自建提示框（替代原生 alert） ----
  var toastHost = null;

  function ensureToastHost() {
    if (toastHost) return toastHost;
    toastHost = document.createElement("div");
    toastHost.className = "toast-host";
    toastHost.setAttribute("data-role", "toast-host");
    document.body.appendChild(toastHost);
    return toastHost;
  }

  function showToast(message, kind) {
    var host = ensureToastHost();
    var item = document.createElement("div");
    item.className = "toast toast-" + (kind || "info");

    var icon = document.createElement("span");
    icon.className = "toast-icon";
    icon.textContent = kind === "error" ? "!" : kind === "success" ? "✓" : "i";

    var text = document.createElement("span");
    text.className = "toast-text";
    text.textContent = message;

    var close = document.createElement("button");
    close.type = "button";
    close.className = "toast-close";
    close.setAttribute("aria-label", "关闭");
    close.textContent = "×";
    close.addEventListener("click", function () { remove(); });

    item.appendChild(icon);
    item.appendChild(text);
    item.appendChild(close);
    host.appendChild(item);

    var timer = setTimeout(remove, kind === "error" ? 6000 : 3200);

    function remove() {
      clearTimeout(timer);
      item.classList.add("toast-hide");
      setTimeout(function () {
        if (item.parentNode) item.parentNode.removeChild(item);
      }, 220);
    }
    return item;
  }

  // ---- 自建确认框（替代原生 confirm） ----
  function showConfirm(message, onConfirm) {
    var overlay = document.createElement("div");
    overlay.className = "dialog-overlay";

    var box = document.createElement("div");
    box.className = "dialog";

    var title = document.createElement("h3");
    title.className = "dialog-title";
    title.textContent = "请确认";

    var body = document.createElement("p");
    body.className = "dialog-body";
    body.textContent = message;

    var actions = document.createElement("div");
    actions.className = "dialog-actions";

    var cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn";
    cancel.textContent = "取消";

    var ok = document.createElement("button");
    ok.type = "button";
    ok.className = "btn btn-danger";
    ok.textContent = "确认";

    function close() {
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      document.removeEventListener("keydown", onKey);
    }

    function onKey(event) {
      if (event.key === "Escape") close();
    }

    cancel.addEventListener("click", close);
    ok.addEventListener("click", function () {
      close();
      onConfirm();
    });
    overlay.addEventListener("click", function (event) {
      if (event.target === overlay) close();
    });
    document.addEventListener("keydown", onKey);

    actions.appendChild(cancel);
    actions.appendChild(ok);
    box.appendChild(title);
    box.appendChild(body);
    box.appendChild(actions);
    overlay.appendChild(box);
    document.body.appendChild(overlay);
    ok.focus();
    return overlay;
  }

  function showError(message, scope) {
    var box = (scope || document).querySelector('[data-role="form-error"]');
    if (box) {
      box.textContent = message;
      box.classList.remove("hidden");
    }
    showToast(message, "error");
  }

  function showMessage(message) {
    showToast(message, "success");
  }

  function errorText(result, fallback) {
    var err = result && result.data && result.data.error;
    if (!err) return fallback;
    if (err.details && err.details.length) {
      var parts = err.details.map(function (d) {
        return (d.field ? d.field + ": " : "") + (d.reason || "");
      });
      return err.message + " " + parts.join("; ");
    }
    return err.message || fallback;
  }

  function parseExpected(raw) {
    // 期望值输入框：尝试解析为 JSON 字面量，失败则按原始字符串处理
    if (raw === null || raw === undefined || raw === "") return null;
    var text = String(raw).trim();
    if (text === "true") return true;
    if (text === "false") return false;
    if (text === "null") return null;
    if (/^-?\d+(\.\d+)?$/.test(text)) return Number(text);
    if (text.charAt(0) === "[" || text.charAt(0) === "{") {
      try { return JSON.parse(text); } catch (e) { return raw; }
    }
    return raw;
  }

  // ---- 探针保存（含 SMTP 源、收件人勾选、规则） ----
  var saveForm = document.querySelector('[data-action="save-probe"]');
  if (saveForm) {
    saveForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var data = new FormData(saveForm);
      var headersText = (data.get("headers") || "").trim();
      var bodyText = (data.get("body") || "").trim();
      var payload = {
        name: data.get("name"),
        url: data.get("url"),
        method: data.get("method"),
        headers: {},
        body: null,
        rule_mode: data.get("rule_mode"),
        interval_seconds: Number(data.get("interval_seconds")),
        timeout_seconds: Number(data.get("timeout_seconds")),
        fail_threshold: Number(data.get("fail_threshold")),
        cooldown_minutes: Number(data.get("cooldown_minutes")),
        enabled: data.get("enabled") === "on",
        smtp_source_id: data.get("smtp_source_id")
          ? Number(data.get("smtp_source_id"))
          : null,
        recipient_ids: collectChecked("recipient_ids"),
        rules: collectRules(saveForm)
      };
      if (headersText) {
        try { payload.headers = JSON.parse(headersText); }
        catch (e) { showError("请求头不是合法 JSON"); return; }
      }
      if (bodyText) {
        try { payload.body = JSON.parse(bodyText); }
        catch (e) { payload.body = bodyText; }
      }

      var probeId = saveForm.getAttribute("data-id");
      var request = probeId
        ? api("PATCH", "/api/probes/" + probeId, payload)
        : api("POST", "/api/probes", payload);

      request.then(function (result) {
        if (!result.ok) {
          showError(errorText(result, "保存失败"));
          return;
        }
        showMessage("探针已保存");
        setTimeout(function () { window.location.href = "/probes/" + result.data.id; }, 400);
      }).catch(function () { showError("网络错误，保存失败"); });
    });
  }

  // ---- 顶部导航：滚动时加投影，始终置顶（position: sticky 已在 CSS 中） ----
  var topbar = document.querySelector('[data-role="topbar"]');
  if (topbar) {
    var ticking = false;
    function updateTopbar() {
      topbar.classList.toggle("topbar-scrolled", window.scrollY > 4);
      ticking = false;
    }
    window.addEventListener("scroll", function () {
      if (ticking) return;
      ticking = true;
      window.requestAnimationFrame(updateTopbar);
    }, { passive: true });
    updateTopbar();
  }

  function collectChecked(name) {
    var nodes = document.querySelectorAll('input[name="' + name + '"]:checked');
    return Array.prototype.map.call(nodes, function (node) {
      return Number(node.value);
    });
  }

  // 规则编辑器：每个 .rule-row 是一条规则
  function collectRules(scope) {
    var rows = scope.querySelectorAll(".rule-row");
    var rules = [];
    Array.prototype.forEach.call(rows, function (row) {
      var targetType = row.querySelector("[data-role=rule-target]").value;
      var operator = row.querySelector("[data-role=rule-operator]").value;
      var pathEl = row.querySelector("[data-role=rule-path]");
      var expectedEl = row.querySelector("[data-role=rule-expected]");
      var severity = row.querySelector("[data-role=rule-severity]").value;
      var enabled = row.querySelector("[data-role=rule-enabled]").checked;
      var path = pathEl ? pathEl.value.trim() : "";
      if ((targetType === "json_path" || targetType === "header") && !path) {
        showError("json_path / header 类型的规则必须填写路径");
        return;
      }
      rules.push({
        target_type: targetType,
        operator: operator,
        path: path || null,
        expected: parseExpected(expectedEl ? expectedEl.value : ""),
        severity: severity,
        enabled: enabled,
        sort_order: rules.length
      });
    });
    return rules;
  }

  // ---- 规则行增删（探针编辑页） ----
  var rulesHost = document.querySelector('[data-role="rules-host"]');
  var ruleTemplate = document.querySelector('[data-role="rule-template"]');
  if (rulesHost && ruleTemplate) {
    // 「添加规则行」按钮位于 host 之外，因此用文档级委托
    document.addEventListener("click", function (event) {
      var target = event.target.closest("[data-action=add-rule-row]");
      if (!target) return;
      event.preventDefault();
      var row = ruleTemplate.content.cloneNode(true);
      var index = rulesHost.querySelectorAll(".rule-row").length + 1;
      row.querySelector("[data-role=rule-index]").textContent = index;
      rulesHost.appendChild(row);
    });
    rulesHost.addEventListener("click", function (event) {
      var target = event.target.closest("[data-action=remove-rule-row]");
      if (!target) return;
      event.preventDefault();
      var row = target.closest(".rule-row");
      if (row) row.parentNode.removeChild(row);
      renumberRules();
    });
  }

  function renumberRules() {
    var rows = document.querySelectorAll('[data-role="rules-host"] .rule-row');
    Array.prototype.forEach.call(rows, function (row, index) {
      var label = row.querySelector("[data-role=rule-index]");
      if (label) label.textContent = index + 1;
    });
  }

  // ---- 收件人库 ----
  var recipientForm = document.querySelector('[data-action="add-recipient"]');
  if (recipientForm) {
    recipientForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var data = new FormData(recipientForm);
      api("POST", "/api/settings/recipients", {
        email: data.get("email"),
        name: data.get("name") || "",
        enabled: true
      }).then(function (result) {
        if (!result.ok) {
          showError(errorText(result, "添加失败"));
          return;
        }
        showMessage("收件人已添加");
        window.location.reload();
      });
    });
  }

  // ---- 白名单 ----
  var allowForm = document.querySelector('[data-action="add-allowlist"]');
  if (allowForm) {
    allowForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var data = new FormData(allowForm);
      api("POST", "/api/settings/allowlist", { pattern: data.get("pattern") })
        .then(function (result) {
          if (!result.ok) {
            showError(errorText(result, "添加失败"));
            return;
          }
          showMessage("已添加白名单条目");
          window.location.reload();
        });
    });
  }

  // ---- 修改密码 ----
  var passwordForm = document.querySelector('[data-action="change-password"]');
  if (passwordForm) {
    passwordForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var data = new FormData(passwordForm);
      api("POST", "/api/auth/password", {
        old_password: data.get("old_password"),
        new_password: data.get("new_password"),
        confirm_password: data.get("confirm_password")
      }).then(function (result) {
        if (!result.ok) {
          showError(errorText(result, "修改失败"), passwordForm);
          return;
        }
        showMessage("密码已修改，请重新登录");
        setTimeout(function () { window.location.href = "/login"; }, 600);
      }).catch(function () { showError("网络错误，修改失败", passwordForm); });
    });
  }

  // ---- SMTP 源保存 ----
  var smtpSaveForm = document.querySelector('[data-action="save-smtp"]');
  if (smtpSaveForm) {
    smtpSaveForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var data = new FormData(smtpSaveForm);
      var sourceId = smtpSaveForm.getAttribute("data-id");
      var payload = {
        name: data.get("name"),
        host: data.get("host"),
        port: Number(data.get("port")),
        username: data.get("username"),
        password: data.get("password") || null,
        use_ssl: data.get("use_ssl") === "on",
        from_addr: data.get("from_addr"),
        enabled: data.get("enabled") === "on"
      };
      var request = sourceId
        ? api("PATCH", "/api/settings/smtp-sources/" + sourceId, payload)
        : api("POST", "/api/settings/smtp-sources", payload);
      request.then(function (result) {
        if (!result.ok) {
          showError(errorText(result, "保存失败"));
          return;
        }
        showMessage("SMTP 源已保存");
        window.location.reload();
      });
    });
  }

  // ---- SMTP 源测试 ----
  var smtpTestForm = document.querySelector('[data-action="test-smtp"]');
  if (smtpTestForm) {
    smtpTestForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var data = new FormData(smtpTestForm);
      var sourceId = data.get("source_id");
      var url = sourceId
        ? "/api/settings/smtp-sources/" + sourceId + "/test"
        : "/api/settings/smtp/test";
      api("POST", url, { email: data.get("email") }).then(function (result) {
        if (!result.ok) {
          showError(errorText(result, "发送失败"));
          return;
        }
        showMessage("测试邮件已发送");
      });
    });
  }

  // ---- SMTP 源：表单显隐与编辑回填 ----
  function smtpSourceForm() {
    return document.getElementById("smtp-form");
  }

  function resetSmtpForm() {
    var form = smtpSourceForm();
    if (!form) return;
    form.reset();
    form.removeAttribute("data-id");
    form.querySelector("[name=name]").value = "";
    form.querySelector("[name=use_ssl]").checked = true;
    form.querySelector("[name=enabled]").checked = true;
    form.querySelector("[name=port]").value = 465;
  }

  document.addEventListener("click", function (event) {
    var target = event.target.closest("[data-action=toggle-smtp-form]");
    if (!target) return;
    event.preventDefault();
    var form = smtpSourceForm();
    if (!form) return;
    if (form.classList.contains("hidden")) {
      resetSmtpForm();
      form.classList.remove("hidden");
      form.querySelector("[name=name]").focus();
    } else {
      form.classList.add("hidden");
    }
  });

  document.addEventListener("click", function (event) {
    var target = event.target.closest("[data-action=edit-smtp-source]");
    if (!target) return;
    event.preventDefault();
    var form = smtpSourceForm();
    if (!form) return;
    form.classList.remove("hidden");
    form.setAttribute("data-id", target.getAttribute("data-id"));
    form.querySelector("[name=name]").value = target.getAttribute("data-name") || "";
    form.querySelector("[name=host]").value = target.getAttribute("data-host") || "";
    form.querySelector("[name=port]").value = target.getAttribute("data-port") || 465;
    form.querySelector("[name=username]").value = target.getAttribute("data-username") || "";
    form.querySelector("[name=from_addr]").value = target.getAttribute("data-from-addr") || "";
    form.querySelector("[name=password]").value = "";
    form.querySelector("[name=use_ssl]").checked = target.getAttribute("data-use-ssl") === "1";
    form.querySelector("[name=enabled]").checked = target.getAttribute("data-enabled") === "1";
    form.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  // ---- 委托：按钮动作 ----
  document.addEventListener("click", function (event) {
    var target = event.target.closest("[data-action]");
    if (!target) return;
    var action = target.getAttribute("data-action");
    var id = target.getAttribute("data-id");

    if (action === "toggle-probe") {
      var enabled = target.getAttribute("data-enabled") === "1";
      api("POST", "/api/probes/" + id + (enabled ? "/disable" : "/enable"))
        .then(function (result) {
          if (!result.ok) { showError("操作失败"); return; }
          window.location.reload();
        });
    } else if (action === "delete-probe") {
      showConfirm("确认删除该探针？相关规则与记录会一并删除。", function () {
        api("DELETE", "/api/probes/" + id).then(function (result) {
          if (!result.ok) { showError("删除失败"); return; }
          window.location.href = "/probes";
        });
      });
    } else if (action === "delete-rule") {
      showConfirm("确认删除该规则？", function () {
        api("DELETE", "/api/rules/" + id).then(function () { window.location.reload(); });
      });
    } else if (action === "delete-recipient") {
      showConfirm("确认删除该收件人？已勾选它的探针将不再通知此人。", function () {
        api("DELETE", "/api/settings/recipients/" + id).then(function () {
          showMessage("收件人已删除");
          window.location.reload();
        });
      });
    } else if (action === "toggle-recipient") {
      api("PATCH", "/api/settings/recipients/" + id, {
        enabled: target.getAttribute("data-enabled") === "1" ? false : true
      }).then(function (result) {
        if (!result.ok) { showError("操作失败"); return; }
        window.location.reload();
      });
    } else if (action === "delete-smtp-source") {
      showConfirm("确认删除该 SMTP 源？使用它的探针将回退到默认源。", function () {
        api("DELETE", "/api/settings/smtp-sources/" + id).then(function () {
          showMessage("SMTP 源已删除");
          window.location.reload();
        });
      });
    } else if (action === "delete-allowlist") {
      showConfirm("确认删除该白名单条目？", function () {
        api("DELETE", "/api/settings/allowlist/" + id).then(function () {
          showMessage("已删除白名单条目");
          window.location.reload();
        });
      });
    } else if (action === "resend-alert") {
      api("POST", "/api/alerts/" + id + "/resend").then(function (result) {
        if (!result.ok) {
          showError(errorText(result, "重发失败"));
          return;
        }
        showMessage("告警邮件已重发");
        window.location.reload();
      });
    } else if (action === "ack-alert") {
      api("POST", "/api/alerts/" + id + "/ack").then(function () { window.location.reload(); });
    } else if (action === "reload-scheduler") {
      api("POST", "/api/settings/scheduler/reload").then(function (result) {
        if (!result.ok) { showError("重载失败"); return; }
        showMessage("已重载 " + result.data.reloaded + " 个探针任务");
      });
    } else if (action === "test-probe") {
      var box = document.getElementById("test-result");
      box.classList.remove("hidden");
      // 用 DOM API 构建，避免服务端返回文本（含被监控接口的响应内容）被当作 HTML 解析
      box.textContent = "";
      box.appendChild(buildTestBox("正在测试...", null));
      api("POST", "/api/probes/" + id + "/test").then(function (result) {
        box.textContent = "";
        if (!result.ok) {
          var err = result.data && result.data.error;
          box.appendChild(buildTestBox("测试失败", err ? err.message : "未知错误"));
          return;
        }
        var data = result.data;
        var title = "测试结果：" + (data.ok ? "通过" : "失败") +
          "（HTTP " + (data.http_status === null || data.http_status === undefined ? "-" : data.http_status) +
          "，" + (data.latency_ms || 0) + " ms）";
        var node = buildTestBox(title, null);
        if (data.rules && data.rules.length) {
          var list = document.createElement("div");
          data.rules.forEach(function (rule) {
            var row = document.createElement("div");
            row.className = "test-rule";

            var badge = document.createElement("span");
            badge.className = "badge badge-" + (rule.passed ? "up" : "down");
            badge.textContent = rule.passed ? "通过" : "失败";

            var target2 = document.createElement("span");
            target2.textContent = rule.path || rule.target_type;

            var message = document.createElement("span");
            message.textContent = rule.message;

            row.appendChild(badge);
            row.appendChild(target2);
            row.appendChild(message);
            list.appendChild(row);
          });
          node.appendChild(list);
        }
        box.appendChild(node);
      });
    }
  });

  function buildTestBox(title, message) {
    var wrapper = document.createElement("div");
    wrapper.className = "test-box";

    var heading = document.createElement("h3");
    heading.textContent = title;
    wrapper.appendChild(heading);

    if (message) {
      var paragraph = document.createElement("p");
      paragraph.textContent = message;
      wrapper.appendChild(paragraph);
    }
    return wrapper;
  }
})();
