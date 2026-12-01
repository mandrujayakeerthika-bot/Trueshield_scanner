const tabs = document.querySelectorAll(".tab");
const input = document.getElementById("messageInput");
const label = document.getElementById("inputLabel");
const count = document.getElementById("charCount");
const scanBtn = document.getElementById("scanTextBtn");
const fileInput = document.getElementById("fileInput");
const dropzone = document.getElementById("dropzone");
let mode = "sms";

const labels = {
  sms: ["Paste your SMS message", "Paste a suspicious SMS message here..."],
  email: ["Paste email content", "Paste the email subject and message here..."],
  url: ["Paste a website link", "https://example.com"]
};
tabs.forEach(tab => tab.addEventListener("click", () => {
  tabs.forEach(t => t.classList.remove("active"));
  tab.classList.add("active");
  mode = tab.dataset.mode;
  label.textContent = labels[mode][0];
  input.placeholder = labels[mode][1];
}));

input.addEventListener("input", () => count.textContent = `${input.value.length.toLocaleString()} / 20,000`);
scanBtn.addEventListener("click", async () => {
  if (!input.value.trim()) return showError("Please paste a message, email or URL first.");
  await runScan(async () => {
    const response = await fetch("/api/scan-text", {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({text: input.value, source: mode.toUpperCase()})
    });
    return parseResponse(response);
  });
});

document.getElementById("browseBtn").addEventListener("click", e => { e.stopPropagation(); fileInput.click(); });
dropzone.addEventListener("click", e => { if (e.target.id !== "browseBtn") fileInput.click(); });
dropzone.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") fileInput.click(); });
fileInput.addEventListener("change", () => { if (fileInput.files[0]) uploadFile(fileInput.files[0]); });
["dragenter","dragover"].forEach(ev => dropzone.addEventListener(ev, e => {e.preventDefault();dropzone.classList.add("dragover");}));
["dragleave","drop"].forEach(ev => dropzone.addEventListener(ev, e => {e.preventDefault();dropzone.classList.remove("dragover");}));
dropzone.addEventListener("drop", e => {const file=e.dataTransfer.files[0];if(file) uploadFile(file);});

async function uploadFile(file) {
  const allowed = /\.(png|jpe?g|webp|pdf|txt|eml|csv)$/i;
  if (!allowed.test(file.name)) return showError("Unsupported file type. Please choose a supported file.");
  if (file.size > 12*1024*1024) return showError("File is larger than 12 MB.");
  await runScan(async () => {
    const form = new FormData(); form.append("file", file);
    const response = await fetch("/api/scan-file", {method:"POST", body:form});
    return parseResponse(response);
  });
}

async function parseResponse(response) {
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Scan failed.");
  return data;
}
async function runScan(callback) {
  setView("loading");
  scanBtn.disabled = true;
  try { const result = await callback(); renderResult(result); }
  catch (err) { setView("empty"); showError(err.message || "Something went wrong."); }
  finally { scanBtn.disabled = false; }
}
function renderResult(data) {
  setView("result");
  const verdict = data.verdict || "UNKNOWN";
  document.getElementById("verdict").textContent = verdict;
  document.getElementById("riskScore").textContent = data.risk ?? 0;
  document.getElementById("verdictSummary").textContent =
    verdict === "HIGH RISK" ? "Several strong warning patterns were detected. Do not use links or provide sensitive information." :
    verdict === "SUSPICIOUS" ? "Warning patterns were detected. Verify through an official channel before taking action." :
    verdict === "UNVERIFIED" ? "There was not enough readable information to assess this item." :
    "No obvious warning patterns were found. This does not prove the content is safe.";
  const card = document.getElementById("verdictCard");
  card.className = "verdict-card " + (verdict === "HIGH RISK" ? "unsafe" : verdict === "SUSPICIOUS" || verdict === "UNVERIFIED" ? "suspicious" : "safe");
  document.getElementById("reportId").textContent = "SCAN COMPLETE";
  const reasons = document.getElementById("reasonList"); reasons.innerHTML = "";
  (data.reasons || ["No details available."]).forEach(reason => {const li=document.createElement("li");li.textContent=reason;reasons.appendChild(li);});
  const urls = document.getElementById("urlList"); urls.innerHTML = "";
  const urlSection = document.getElementById("urlSection");
  if (data.urls && data.urls.length) {
    urlSection.classList.remove("hidden");
    data.urls.forEach(item => {
      const div=document.createElement("div");div.className="url-item";
      const u=document.createElement("div");u.textContent=item.url;
      const s=document.createElement("strong");s.textContent=`${item.verdict} · Risk ${item.risk}/100`;
      div.append(u,s);
      (item.reasons||[]).forEach(r=>{const p=document.createElement("div");p.textContent="• "+r;p.style.color="#9db2c8";p.style.marginTop="5px";div.appendChild(p);});
      urls.appendChild(div);
    });
  } else urlSection.classList.add("hidden");
  const extractSection=document.getElementById("extractSection");
  if(data.extracted_preview){extractSection.classList.remove("hidden");document.getElementById("extractPreview").textContent=data.extracted_preview;}
  else extractSection.classList.add("hidden");
  if(data.note) document.getElementById("disclaimer").textContent=data.note;
  else document.getElementById("disclaimer").textContent="Automated checks can make mistakes. A low-risk result does not guarantee safety.";
}
function setView(view) {
  document.getElementById("emptyState").classList.toggle("hidden",view!=="empty");
  document.getElementById("loadingState").classList.toggle("hidden",view!=="loading");
  document.getElementById("resultContent").classList.toggle("hidden",view!=="result");
}
function showError(message) { alert(message); }
document.getElementById("scanAnother").addEventListener("click", () => {
  input.value="";count.textContent="0 / 20,000";fileInput.value="";setView("empty");
  document.getElementById("reportId").textContent="WAITING";
});
