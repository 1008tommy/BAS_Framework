const controlReports = (() => {
  const controls = {wazuh:"Wazuh",s1:"SentinelOne"};
  let saved = DATA.report_files || [];
  const states = {saved:"Available",missing:"Missing",unreadable:"Unreadable JSON",invalid:"Invalid rows"};
  const filters = ["reportScenario","reportHost","reportState","reportSearch"];
  const pageSize = 25;
  let initialized = false, visible = [], page = 0;
  const endpoints = runs => [...new Set(runs.map(r => r.endpoint).filter(Boolean))].sort();
  const scenarioName = run => run.scenario_name || "Unknown scenario";
  const ready = run => !run.issues.length && Object.values(run.files).every(f => f.status === "saved");

  function facts(pairs){
    const list = el("dl","facts");
    for (const [key,value] of pairs){
      const dd = el("dd",key === "SHA-256" ? "reportHash" : null,value || "Unknown");
      list.append(el("dt",null,key),dd);
    }
    return list;
  }

  function context(){
    const hosts = endpoints(saved);
    const lines = [
      ["Controls",Object.values(controls).join(", ")],
      ["Endpoints",hosts.length > 3 ? String(hosts.length) : hosts.join(", ") || "Unknown"],
      ["Saved",plural(saved.length,"run")]
    ];
    $("ctx").replaceChildren();
    for (const [label,value] of lines) $("ctx").append(el("dt",null,label),el("dd",null,value));
  }

  function syncScenarios(){
    const previous = $("reportScenario").value;
    const names = [...new Set(saved.map(scenarioName))].sort((a,b) => a.localeCompare(b,undefined,{numeric:true}));
    fill("reportScenario","All scenarios",names);
    if (names.includes(previous)) $("reportScenario").value = previous;
    syncEndpoints();
  }

  const live = SERVED || DATA.live_reports === true;
  const isActive = () => live && !document.hidden && location.hash === "#reports";
  let pending = false;
  async function refresh(){
    if (!isActive() || pending) return;
    pending = true;
    const status = $("reportSync");
    const request = new AbortController();
    const timer = setTimeout(() => request.abort(),9000);
    try {
      const res = await fetch("/api/report-files",{cache:"no-store",signal:request.signal});
      if (!res.ok) throw new Error("Report index unavailable");
      const files = await res.json();
      if (!isActive()) return;
      if (!Array.isArray(files) || files.some(r => !r?.run_id || !r.files?.wazuh || !r.files?.s1 ||
          !Array.isArray(r.issues))) throw new Error("Invalid report index");
      if (JSON.stringify(files) !== JSON.stringify(saved)){
        const previousPage = page;
        const expanded = new Set(Array.from($("reportRows").querySelectorAll("tr.open"),tr => tr.dataset.run));
        saved = files;
        syncScenarios();
        context();
        page = Math.min(previousPage,Math.max(0,Math.ceil(visible.length/pageSize)-1));
        if (page) table();
        for (const row of $("reportRows").querySelectorAll("tr.row")){
          if (expanded.has(row.dataset.run)) row.querySelector("button").click();
        }
      }
      status.classList.remove("retry");
      status.textContent = "Auto-refresh every 10 seconds";
    } catch {
      status.classList.add("retry");
      status.textContent = "Showing saved data. Retrying in 10 seconds.";
    } finally {
      clearTimeout(timer);
      pending = false;
    }
  }
  function show(){
    context();
    if (!initialized){
      syncScenarios();
      if (live){
        $("reportSync").hidden = false;
        $("reportSync").textContent = "Checking saved reports…";
        setInterval(refresh,10000);
        document.addEventListener("visibilitychange",refresh);
      }
      initialized = true;
    }
    refresh();
  }

  function clear(){
    filters.forEach(id => { $(id).value = ""; });
    syncEndpoints();
  }
  function syncEndpoints(){
    const scenario = $("reportScenario").value, host = $("reportHost").value;
    const choices = endpoints(saved.filter(r => !scenario || scenarioName(r) === scenario));
    fill("reportHost","All endpoints",choices);
    if (choices.includes(host)) $("reportHost").value = host;
    $("reportScenario").title = scenario || "All scenarios";
    update();
  }
  function update(){
    const scenario = $("reportScenario").value;
    const host = $("reportHost").value, mode = $("reportState").value;
    const search = $("reportSearch").value.trim().toLowerCase();
    visible = saved.filter(r => {
      if (scenario && scenarioName(r) !== scenario) return false;
      if (host && r.endpoint !== host) return false;
      if (mode && (mode === "ready") !== ready(r)) return false;
      return !search || [r.name,r.run_id,r.operation_id,r.endpoint].join(" ").toLowerCase().includes(search);
    });
    page = 0;
    $("reportExport").disabled = visible.length === 0;
    const receipts = visible.flatMap(r => Object.values(r.files));
    const total = key => {
      const files = visible.map(r => r.files[key]).filter(f => f.status === "saved");
      return files.length ? files.reduce((n,f) => n + f.rows,0) : "None";
    };
    const totals = [
      ["Runs",visible.length],["Endpoints",endpoints(visible).length],
      ["Files available",receipts.filter(f => f.status === "saved").length," / " + receipts.length],
      ["Wazuh rows",total("wazuh")],["SentinelOne rows",total("s1")]
    ];
    $("reportKpis").replaceChildren(...totals.map(([name,value,suffix]) => {
      const kpi = el("div","kpi"), n = el("div","n",value.toLocaleString());
      if (suffix) n.append(el("small",null,suffix));
      kpi.append(el("div","l",name),n);
      return kpi;
    }));
    table();
  }

  function fileDetails(run){
    const box = el("div");
    box.append(facts([["Run folder",run.run_id],["Operation ID",run.operation_id]]));
    for (const warning of run.issues){
      const note = el("p","reportMessage");
      note.append(icon("warn"),el("span",null,warning));
      box.append(note);
    }
    const files = el("div","reportFiles");
    for (const [key,receipt] of Object.entries(run.files)){
      const card = el("div","panel");
      const details = [["File",DATA.report_paths[key]],["Status",states[receipt.status]]];
      if (receipt.rows !== null) details.push(["Rows",receipt.rows.toLocaleString()]);
      if (receipt.size !== null) details.push(["Size",receipt.size.toLocaleString() + " bytes"]);
      if (receipt.sha256) details.push(["SHA-256",receipt.sha256]);
      card.append(el("div","strong",controls[key]),facts(details));
      files.append(card);
    }
    box.append(files);
    return box;
  }

  function rowCount(f){
    const cell = el("td","reportCount");
    if (f.status === "saved") cell.append(document.createTextNode(plural(f.rows,"row")));
    else cell.append(icon("warn"),document.createTextNode(states[f.status]));
    return cell;
  }
  function renderRow(r,index){
    const tr = el("tr","row"), title = el("td","reportTitle");
    tr.dataset.run = r.run_id;
    title.append(el("div","strong",r.name));
    if (r.operation_id) title.append(el("div","small","Operation " + r.operation_id.slice(0,8)));
    if (r.issues.length) title.append(el("div","small","Check file details"));
    tr.append(title,el("td",null,r.endpoint || "Unknown"),rowCount(r.files.wazuh),rowCount(r.files.s1),
      el("td","time",fmtTime(r.saved_at) || "Unknown"));
    const action = el("td","reportAction"), button = el("button","reportLink","Details");
    button.type = "button";
    button.setAttribute("aria-expanded","false");
    button.setAttribute("aria-label","Details for " + r.name);
    action.append(button);
    tr.append(action);
    Array.from(tr.cells).forEach((cell,i) => { cell.dataset.col = $("reportColumns").cells[i].textContent; });
    const detail = el("tr","det");
    detail.id = "reportDetail-" + index;
    detail.hidden = true;
    button.setAttribute("aria-controls",detail.id);
    function toggle(){
      if (!detail.firstChild){
        const cell = el("td");
        cell.colSpan = tr.cells.length;
        cell.append(fileDetails(r));
        detail.append(cell);
      }
      detail.hidden = !detail.hidden;
      button.setAttribute("aria-expanded",String(!detail.hidden));
      tr.classList.toggle("open",!detail.hidden);
    }
    tr.addEventListener("click",event => {
      if (event.target === button || !window.getSelection()?.toString()) toggle();
    });
    $("reportRows").append(tr,detail);
  }
  function table(){
    const begin = page * pageSize, end = Math.min(begin + pageSize,visible.length);
    $("reportCount").textContent = visible.length > pageSize
      ? (begin+1) + "–" + end + " of " + plural(visible.length,"run")
      : visible.length + " of " + plural(saved.length,"run");
    $("reportPages").hidden = visible.length <= pageSize;
    $("reportPrev").disabled = page === 0;
    $("reportNext").disabled = end >= visible.length;
    $("reportRows").replaceChildren();
    if (!visible.length){
      const tr = el("tr"), td = el("td","empty",saved.length ? "No reports match these filters." : "No saved reports found.");
      td.colSpan = $("reportColumns").cells.length;
      tr.append(td);
      $("reportRows").append(tr);
    } else visible.slice(begin,end).forEach(renderRow);
  }

  function csv(fields,rows){
    function cell(value){
      let s = String(value ?? "");
      if (/^[\t\n\r']|^\s*[=+@-]/.test(s)) s = "'" + s;
      return /[",\n\r]/.test(s) ? '"' + s.replaceAll('"','""') + '"' : s;
    }
    const lines = rows.map(row => fields.map(k => cell(row[k])).join(","));
    return "\ufeff" + [fields.join(","),...lines,""].join("\r\n");
  }

  function exportFiles(){
    const columns = ["run_id","name","operation_id","endpoint","saved_at","control","file_name","status",
      "rows","size_bytes","sha256","notes"];
    const rows = visible.flatMap(r => Object.entries(r.files).map(([key,f]) => ({
      ...r,control:controls[key],file_name:DATA.report_paths[key],status:f.status,
      rows:f.rows,size_bytes:f.size,sha256:f.sha256,notes:r.issues.join(" ")
    })));
    download("control-files.csv",csv(columns,rows),"text/csv;charset=utf-8");
  }
  $("reportExport").onclick = exportFiles;
  $("reportClear").onclick = clear;
  $("reportPrev").onclick = () => { page--; table(); $("reportTableTitle").scrollIntoView({block:"start"}); };
  $("reportNext").onclick = () => { page++; table(); $("reportTableTitle").scrollIntoView({block:"start"}); };
  $("reportScenario").onchange = syncEndpoints;
  $("reportHost").onchange = $("reportState").onchange = update;
  $("reportSearch").oninput = update;
  return {show};
})();
