/* ================================================================
   Zırh Vault — app.js
   İstemci tarafı SPA mantığı: navigasyon, formlar, API çağrıları, görüntüleme
   ================================================================ */

(function () {
  "use strict";

  /* ---- Durum ---- */
  let currentBundle = null;
  let currentPrivateKey = null;
  let decryptedFileB64 = null;

  /* ---- DOM Yardımcıları ---- */
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => document.querySelectorAll(sel);

  function show(el) {
    if (typeof el === "string") el = $(el);
    el && el.classList.remove("hidden");
  }
  function hide(el) {
    if (typeof el === "string") el = $(el);
    el && el.classList.add("hidden");
  }

  /* ---- Navigasyon ---- */
  function switchView(viewName) {
    $$(".view").forEach((v) => v.classList.remove("active"));
    $$(".nav-btn").forEach((b) => b.classList.remove("active"));
    const view = $(`#view-${viewName}`);
    const btn = $(`[data-view="${viewName}"]`);
    if (view) view.classList.add("active");
    if (btn) btn.classList.add("active");
  }

  $$(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  /* ---- Bildirim ---- */
  function toast(msg, type = "info") {
    const container = $("#toast-container");
    const el = document.createElement("div");
    el.className = `toast toast-${type}`;
    el.textContent = msg;
    container.appendChild(el);
    requestAnimationFrame(() => el.classList.add("show"));
    setTimeout(() => {
      el.classList.remove("show");
      setTimeout(() => el.remove(), 300);
    }, 3500);
  }

  /* ---- Yükleniyor ---- */
  function showLoading() {
    show("#loading-overlay");
  }
  function hideLoading() {
    hide("#loading-overlay");
  }

  /* ---- API yardımcısı ---- */
  async function api(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || data.message || "İstek başarısız oldu");
    }
    return data;
  }

  /* ---- Dosya → Base64 ---- */
  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const base64 = reader.result.split(",")[1];
        resolve(base64);
      };
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
  }

  /* ---- Adım Görüntüleme ---- */
  function renderStepper(container, steps) {
    container.innerHTML = "";
    steps.forEach((step, i) => {
      const li = document.createElement("li");
      li.className = `stepper-item stepper-${step.status}`;

      const icon =
        step.status === "success"
          ? "✓"
          : step.status === "failed"
          ? "✗"
          : "–";

      li.innerHTML = `
        <div class="stepper-marker">${icon}</div>
        <div class="stepper-content">
          <strong>${escapeHtml(step.step)}</strong>
          <span>${escapeHtml(step.detail)}</span>
        </div>
      `;

      li.style.animationDelay = `${i * 0.1}s`;
      container.appendChild(li);
    });
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  /* ---- JSON Görüntüleyici ---- */
  function renderJson(container, obj) {
    const json = JSON.stringify(obj, null, 2);
    container.innerHTML = `<pre><code>${syntaxHighlight(json)}</code></pre>`;
  }

  function syntaxHighlight(json) {
    json = json
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
    return json.replace(
      /("(\\u[\da-fA-F]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g,
      function (match) {
        let cls = "json-number";
        if (/^"/.test(match)) {
          if (/:$/.test(match)) {
            cls = "json-key";
          } else {
            cls = "json-string";
          }
        } else if (/true|false/.test(match)) {
          cls = "json-boolean";
        } else if (/null/.test(match)) {
          cls = "json-null";
        }
        return `<span class="${cls}">${match}</span>`;
      }
    );
  }

  /* ================================================================
     PAKET OLUŞTUR
     ================================================================ */

  // Dosya sürükleme alanı
  const dropZone = $("#file-drop-zone");
  const fileInput = $("#create-file");
  const dropContent = $("#file-drop-content");

  if (dropZone && fileInput) {
    dropZone.addEventListener("click", () => fileInput.click());
    dropZone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropZone.classList.add("dragover");
    });
    dropZone.addEventListener("dragleave", () => {
      dropZone.classList.remove("dragover");
    });
    dropZone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropZone.classList.remove("dragover");
      if (e.dataTransfer.files.length) {
        fileInput.files = e.dataTransfer.files;
        showFileName(fileInput.files[0]);
      }
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files.length) showFileName(fileInput.files[0]);
    });
  }

  function showFileName(file) {
    const sizeKb = (file.size / 1024).toFixed(1);
    dropContent.innerHTML = `
      <span class="file-drop-text"><strong>${escapeHtml(file.name)}</strong> (${sizeKb} KB)</span>
      <span class="file-drop-hint">Değiştirmek için tıklayın</span>
    `;
    dropZone.classList.add("has-file");
  }

  // Oluştur Form Gönderimi
  const createForm = $("#create-form");
  if (createForm) {
    createForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const message = $("#create-message").value.trim();
      if (!message) {
        toast("Lütfen bir mesaj girin.", "error");
        $("#create-message").focus();
        return;
      }

      const senderName = $("#create-sender").value.trim();
      let fileB64 = "";

      if (fileInput.files.length) {
        const file = fileInput.files[0];
        if (file.size > 5 * 1024 * 1024) {
          toast("Dosya çok büyük — maks. 5 MB.", "error");
          return;
        }
        fileB64 = await fileToBase64(file);
      }

      showLoading();
      try {
        const result = await api("/package/share", {
          message: message,
          file_content_b64: fileB64,
          sender_name: senderName,
        });

        const data = result.data;
        currentBundle = data.bundle;
        currentPrivateKey = data.private_key_pem;

        // Sonuçları göster
        renderStepper($("#create-stepper"), data.steps);
        show("#create-results-card");
        $("#create-results-card").scrollIntoView({ behavior: "smooth", block: "nearest" });

        // Paylaş görünümünü doldur
        renderJson($("#share-bundle-json"), currentBundle);
        $("#share-private-key").innerHTML = `<pre><code>${escapeHtml(currentPrivateKey)}</code></pre>`;
        $("#btn-copy-bundle").disabled = false;
        $("#btn-download-bundle").disabled = false;
        $("#btn-copy-key").disabled = false;

        toast("Güvenli paket oluşturuldu!", "success");
      } catch (err) {
        toast(err.message || "Paket oluşturulamadı.", "error");
      } finally {
        hideLoading();
      }
    });
  }

  // Paketi Görüntüle → Paylaş sekmesine geç
  const btnViewPackage = $("#btn-view-package");
  if (btnViewPackage) {
    btnViewPackage.addEventListener("click", () => {
      if (!currentBundle) {
        toast("Gösterilecek paket yok. Önce bir tane oluşturun.", "error");
        return;
      }
      switchView("share");
    });
  }

  /* ================================================================
     PAKETİ PAYLAŞ
     ================================================================ */

  // Paketi kopyala
  const btnCopyBundle = $("#btn-copy-bundle");
  if (btnCopyBundle) {
    btnCopyBundle.addEventListener("click", () => {
      if (!currentBundle) return;
      navigator.clipboard
        .writeText(JSON.stringify(currentBundle, null, 2))
        .then(() => toast("Paket panoya kopyalandı!", "success"))
        .catch(() => toast("Kopyalama başarısız.", "error"));
    });
  }

  // Paketi indir
  const btnDownloadBundle = $("#btn-download-bundle");
  if (btnDownloadBundle) {
    btnDownloadBundle.addEventListener("click", () => {
      if (!currentBundle) return;
      downloadJson(currentBundle, "zirh-paket.json");
    });
  }

  // Özel anahtarı kopyala
  const btnCopyKey = $("#btn-copy-key");
  if (btnCopyKey) {
    btnCopyKey.addEventListener("click", () => {
      if (!currentPrivateKey) return;
      navigator.clipboard
        .writeText(currentPrivateKey)
        .then(() => toast("Özel anahtar kopyalandı!", "success"))
        .catch(() => toast("Kopyalama başarısız.", "error"));
    });
  }

  function downloadJson(obj, filename) {
    const blob = new Blob([JSON.stringify(obj, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  /* ================================================================
     PAKETİ DOĞRULA
     ================================================================ */

  // JSON dosyası yükle
  const verifyFileInput = $("#verify-file-input");
  if (verifyFileInput) {
    verifyFileInput.addEventListener("change", async () => {
      if (!verifyFileInput.files.length) return;
      const file = verifyFileInput.files[0];
      try {
        const text = await file.text();
        $("#verify-bundle").value = text;
        toast("Paket dosyadan yüklendi.", "success");
      } catch {
        toast("Dosya okunamadı.", "error");
      }
    });
  }

  // Doğrulama formu
  const verifyForm = $("#verify-form");
  if (verifyForm) {
    verifyForm.addEventListener("submit", async (e) => {
      e.preventDefault();

      const bundleText = $("#verify-bundle").value.trim();
      const privateKey = $("#verify-private-key").value.trim();

      if (!bundleText) {
        toast("Lütfen JSON paketini yapıştırın.", "error");
        return;
      }
      if (!privateKey) {
        toast("Lütfen özel anahtarı girin.", "error");
        return;
      }

      let bundle;
      try {
        bundle = JSON.parse(bundleText);
      } catch {
        toast("Geçersiz JSON formatı.", "error");
        return;
      }

      // Zorunlu alanları kontrol et
      const required = [
        "ciphertext",
        "nonce",
        "tag",
        "encrypted_aes_key_b64",
        "signature_b64",
        "integrity_hash",
        "public_key_pem",
      ];
      const missing = required.filter((f) => !bundle[f]);
      if (missing.length) {
        toast(`Eksik alanlar: ${missing.join(", ")}`, "error");
        return;
      }

      showLoading();
      try {
        const result = await api("/package/verify", {
          ...bundle,
          private_key_pem: privateKey,
        });

        const data = result.data;

        // Sonuç kartını göster
        show("#verify-results-card");
        renderStepper($("#verify-stepper"), data.steps);

        // Sonuç
        const verdict = $("#verify-verdict");
        show(verdict);
        if (data.signature_valid && data.integrity_valid) {
          verdict.className = "verify-verdict verdict-success";
          verdict.innerHTML =
            'Tüm kontroller başarılı — mesaj özgün ve değiştirilmemiş.';
        } else {
          verdict.className = "verify-verdict verdict-fail";
          const issues = [];
          if (!data.signature_valid) issues.push("imza geçersiz");
          if (!data.integrity_valid) issues.push("bütünlük uyuşmuyor");
          verdict.innerHTML = `Uyarı: ${issues.join(", ")}. Mesaj değiştirilmiş olabilir.`;
        }

        // Çözülmüş mesaj
        if (data.message) {
          show("#decrypted-output");
          $("#decrypted-message").textContent = data.message;
        } else {
          hide("#decrypted-output");
        }

        // Çözülmüş dosya
        if (data.file_content_b64) {
          decryptedFileB64 = data.file_content_b64;
          show("#decrypted-file-output");
        } else {
          hide("#decrypted-file-output");
        }

        $("#verify-results-card").scrollIntoView({
          behavior: "smooth",
          block: "nearest",
        });
        toast(
          data.signature_valid && data.integrity_valid
            ? "Paket başarıyla doğrulandı!"
            : "Paket doğrulandı ancak uyarılar var.",
          data.signature_valid && data.integrity_valid ? "success" : "warn"
        );
      } catch (err) {
        toast(err.message || "Doğrulama başarısız.", "error");
      } finally {
        hideLoading();
      }
    });
  }

  // Çözülmüş dosyayı indir
  const btnDownloadFile = $("#btn-download-decrypted-file");
  if (btnDownloadFile) {
    btnDownloadFile.addEventListener("click", () => {
      if (!decryptedFileB64) return;
      try {
        const binary = atob(decryptedFileB64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++)
          bytes[i] = binary.charCodeAt(i);
        const blob = new Blob([bytes]);
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "cozulmus-dosya";
        a.click();
        URL.revokeObjectURL(url);
      } catch {
        toast("Dosya indirilemedi.", "error");
      }
    });
  }

  /* ================================================================
     ARAÇLAR
     ================================================================ */

  // Araç: Şifreleme
  const toolEncryptForm = $("#tool-encrypt-form");
  if (toolEncryptForm) {
    toolEncryptForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = $("#tool-encrypt-text").value.trim();
      if (!text) { toast("Şifrelenecek metin girin.", "error"); return; }

      showLoading();
      try {
        const result = await api("/integrate/all", { aes_plaintext: text });
        const crypto = result.data.crypto;
        if (crypto) {
          const out = $("#tool-encrypt-output");
          show(out);
          out.innerHTML = `
            <div class="tool-result ok">
              <dl>
                <dt>Şifreli Metin</dt><dd class="mono break-all">${escapeHtml(crypto.ciphertext)}</dd>
                <dt>Nonce</dt><dd class="mono break-all">${escapeHtml(crypto.nonce)}</dd>
                <dt>Tag</dt><dd class="mono break-all">${escapeHtml(crypto.tag)}</dd>
              </dl>
            </div>`;
        }
        toast("Şifrelendi!", "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        hideLoading();
      }
    });
  }

  // Araç: Hash
  const toolHashForm = $("#tool-hash-form");
  if (toolHashForm) {
    toolHashForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = $("#tool-hash-text").value.trim();
      const algo = $("#tool-hash-algo").value;
      if (!text) { toast("Hashlenecek metin girin.", "error"); return; }

      showLoading();
      try {
        const result = await api("/hash/text", { text, algorithm: algo });
        const out = $("#tool-hash-output");
        show(out);
        out.innerHTML = `
          <div class="tool-result ok">
            <dl>
              <dt>Algoritma</dt><dd>${escapeHtml(result.data.algorithm.toUpperCase())}</dd>
              <dt>Hash</dt><dd class="mono break-all">${escapeHtml(result.data.hash)}</dd>
            </dl>
          </div>`;
        toast("Hash hesaplandı!", "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        hideLoading();
      }
    });
  }

  // Araç: Anahtar üretimi
  const btnKeygen = $("#btn-tool-keygen");
  if (btnKeygen) {
    btnKeygen.addEventListener("click", async () => {
      showLoading();
      try {
        const result = await api("/keys/generate", {});
        const out = $("#tool-keygen-output");
        show(out);

        out.style.opacity = "0";
        requestAnimationFrame(() => {
          out.style.transition = "opacity 0.3s ease";
          out.style.opacity = "1";
        });

        const pubKey = result.data.public_key_pem;
        const privKey = result.data.private_key_pem;

        out.innerHTML = `
          <div class="tool-result ok">
            <div class="key-section">
              <div class="key-header">
                <h4>Açık Anahtar (Public Key)</h4>
                <button class="btn-ghost btn-copy-keygen" data-key="pub" type="button">Kopyala</button>
              </div>
              <pre class="mono">${escapeHtml(pubKey)}</pre>
            </div>
            <div class="key-section">
              <div class="key-header">
                <h4>Özel Anahtar (Private Key)</h4>
                <button class="btn-ghost btn-copy-keygen" data-key="priv" type="button">Kopyala</button>
              </div>
              <pre class="mono">${escapeHtml(privKey)}</pre>
            </div>
          </div>`;

        out.querySelectorAll(".btn-copy-keygen").forEach((btn) => {
          btn.addEventListener("click", () => {
            const text = btn.dataset.key === "pub" ? pubKey : privKey;
            const label = btn.dataset.key === "pub" ? "Açık anahtar" : "Özel anahtar";
            navigator.clipboard
              .writeText(text)
              .then(() => toast(`${label} kopyalandı!`, "success"))
              .catch(() => toast("Kopyalama başarısız.", "error"));
          });
        });

        toast("RSA anahtarları üretildi!", "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        hideLoading();
      }
    });
  }

  // Araç: İmzalama
  const toolSignForm = $("#tool-sign-form");
  if (toolSignForm) {
    toolSignForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const message = $("#tool-sign-message").value.trim();
      const key = $("#tool-sign-key").value.trim();
      if (!message || !key) { toast("Mesaj ve özel anahtar gerekli.", "error"); return; }

      showLoading();
      try {
        const result = await api("/sign", { message, private_key_pem: key });
        const out = $("#tool-sign-output");
        show(out);
        out.innerHTML = `
          <div class="tool-result ok">
            <dl>
              <dt>İmza</dt><dd class="mono break-all">${escapeHtml(result.data.signature_b64)}</dd>
            </dl>
          </div>`;
        toast("Mesaj imzalandı!", "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        hideLoading();
      }
    });
  }

  // Araç: İmza Doğrulama
  const toolVerifyForm = $("#tool-verify-form");
  if (toolVerifyForm) {
    toolVerifyForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const message = $("#tool-verify-message").value.trim();
      const sig = $("#tool-verify-sig").value.trim();
      const key = $("#tool-verify-key").value.trim();
      if (!message || !sig || !key) { toast("Tüm alanlar zorunludur.", "error"); return; }

      showLoading();
      try {
        const result = await api("/verify", {
          message,
          signature_b64: sig,
          public_key_pem: key,
        });
        const out = $("#tool-verify-output");
        show(out);
        const valid = result.data.valid;
        out.innerHTML = `
          <div class="tool-result ${valid ? "ok" : "fail"}">
            <strong>${valid ? "İmza Geçerli" : "İmza Geçersiz"}</strong>
          </div>`;
        toast(valid ? "Geçerli!" : "Geçersiz!", valid ? "success" : "error");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        hideLoading();
      }
    });
  }

  // Araç: Parola Hashleme
  const toolPasswordForm = $("#tool-password-form");
  if (toolPasswordForm) {
    toolPasswordForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const password = $("#tool-password-text").value;
      const algo = $("#tool-password-algo").value;
      if (!password) { toast("Bir parola girin.", "error"); return; }

      showLoading();
      try {
        const result = await api("/hash/password", { password, algorithm: algo });
        const out = $("#tool-password-output");
        show(out);
        out.innerHTML = `
          <div class="tool-result ok">
            <dl>
              <dt>Algoritma</dt><dd>${escapeHtml(result.data.algorithm)}</dd>
              <dt>Salt (B64)</dt><dd class="mono break-all">${escapeHtml(result.data.salt_b64)}</dd>
              <dt>Hash (B64)</dt><dd class="mono break-all">${escapeHtml(result.data.password_hash_b64)}</dd>
            </dl>
          </div>`;
        toast("Parola hashlendi!", "success");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        hideLoading();
      }
    });
  }

  // Araç: Regex Doğrulama
  const toolRegexForm = $("#tool-regex-form");
  if (toolRegexForm) {
    toolRegexForm.addEventListener("submit", async (e) => {
      e.preventDefault();

      const formData = new FormData();
      formData.append("email", $("#tool-regex-email").value.trim());
      formData.append("phone", $("#tool-regex-phone").value.trim());
      formData.append("iban", $("#tool-regex-iban").value.trim());
      formData.append("tckn", $("#tool-regex-tckn").value.trim());
      formData.append("credit_card", $("#tool-regex-cc").value.trim());

      const payload = {
        email: $("#tool-regex-email").value.trim(),
        phone: $("#tool-regex-phone").value.trim(),
        iban: $("#tool-regex-iban").value.trim(),
        tckn: $("#tool-regex-tckn").value.trim(),
        credit_card: $("#tool-regex-cc").value.trim(),
      };

      showLoading();
      try {
        const result = await api("/integrate/all", payload);
        const validation = result.data.validation;
        const out = $("#tool-regex-output");
        show(out);

        const fieldLabels = {
          email: "E-posta",
          phone: "Telefon",
          iban: "IBAN",
          tckn: "T.C. Kimlik No",
          credit_card: "Kredi Kartı",
        };

        let html = '<div class="tool-result ' + (validation.all_valid ? "ok" : "fail") + '">';
        html += `<strong>${validation.all_valid ? "Tüm alanlar geçerli" : "Bazı alanlarda hata var"}</strong>`;
        html += '<ul class="regex-results">';
        for (const [field, res] of Object.entries(validation.results)) {
          const label = fieldLabels[field] || field;
          html += `<li><strong>${escapeHtml(label)}:</strong> ${escapeHtml(res.message)}</li>`;
        }
        html += "</ul></div>";
        out.innerHTML = html;

        toast(validation.all_valid ? "Tüm alanlar geçerli!" : "Format hataları var.", validation.all_valid ? "success" : "warn");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        hideLoading();
      }
    });
  }

  /* ================================================================
     VERİTABANI
     ================================================================ */

  async function loadDbRecords() {
    const tbody = $("#db-table-body");
    const countEl = $("#db-record-count");
    try {
      const res = await fetch("/api/messages");
      const data = await res.json();
      const records = data.data || [];

      countEl.textContent = `${records.length} kayit`;

      if (records.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="db-empty">Henuz kayit yok. Araclar sekmesinden bir mesaj sifreleyin.</td></tr>';
        return;
      }

      tbody.innerHTML = records.map((r) => `
        <tr>
          <td class="db-id">${r.id}</td>
          <td class="db-date">${escapeHtml(r.tarih)}</td>
          <td><span class="db-badge">${escapeHtml(r.algoritma)}</span></td>
          <td class="mono db-cipher">${escapeHtml(r.ciphertext.substring(0, 40))}...</td>
          <td class="mono db-nonce">${escapeHtml(r.nonce)}</td>
          <td class="mono db-tag">${escapeHtml(r.tag)}</td>
        </tr>
      `).join("");
    } catch {
      tbody.innerHTML = '<tr><td colspan="6" class="db-empty db-error">Veritabanina baglanılamadi.</td></tr>';
      countEl.textContent = "Hata";
    }
  }

  const btnDbRefresh = $("#btn-db-refresh");
  if (btnDbRefresh) {
    btnDbRefresh.addEventListener("click", async () => {
      btnDbRefresh.disabled = true;
      await loadDbRecords();
      btnDbRefresh.disabled = false;
      toast("Kayitlar yenilendi.", "success");
    });
  }

  const btnDbClear = $("#btn-db-clear");
  if (btnDbClear) {
    btnDbClear.addEventListener("click", async () => {
      if (!confirm("Tum kayitlar silinecek. Emin misiniz?")) return;
      try {
        await fetch("/api/messages", { method: "DELETE" });
        await loadDbRecords();
        toast("Tum kayitlar temizlendi.", "success");
      } catch {
        toast("Temizleme basarisiz.", "error");
      }
    });
  }

  // Veritabani sekmesine gecince otomatik yukle
  const navDatabase = $("#nav-database");
  if (navDatabase) {
    navDatabase.addEventListener("click", () => loadDbRecords());
  }

  /* ---- Başlatma ---- */
  console.log("Zırh Vault yüklendi.");
})();
