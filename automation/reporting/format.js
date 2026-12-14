/* Local file reader for the embedded report format. A reviewed outcome is never inferred. */
const reportFormat = (() => {
  const schema = /*__REPORT_SCHEMA__*/null;
  const own = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
  const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
  const requireField = (condition, reason) => { if (!condition) throw new Error(reason); };

  function parse(text){
    let data;
    try { data = JSON.parse(text); }
    catch { throw new Error("This file does not contain valid JSON."); }
    // JSON.parse keeps only the last duplicate key. Check original keys before accepting a report.
    const stack = [];
    for (const [token] of text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"\s*:?|[{}]/g)){
      if (token === "{") stack.push(new Set());
      else if (token === "}") stack.pop();
      else if (token.endsWith(":")){
        const key = JSON.parse(token.slice(0,-1)), keys = stack.at(-1);
        requireField(!keys.has(key), "This JSON contains a duplicate property name.");
        keys.add(key);
      }
    }
    return data;
  }

  // Only the keywords in the bundled draft are supported. No external schema references.
  const patterns = new Map();
  function check(value, rule, path){
    if (rule.$ref) return check(value, schema.$defs[rule.$ref.split("/").pop()], path);
    const problem = reason => { throw new Error(path + " " + reason + "."); };
    const matches = test => {
      try { check(value, test, path); return true; }
      catch (error){ if (error instanceof TypeError || error instanceof RangeError) throw error; return false; }
    };
    if (rule.anyOf && !rule.anyOf.some(matches)) problem("has an invalid value");
    if (rule.not && matches(rule.not)) problem("conflicts with the activity status");
    if (own(rule, "const") && value !== rule.const) problem("must equal " + String(rule.const));
    if (rule.enum && !rule.enum.includes(value)) problem("is outside the allowed values");
    if (rule.type === "string"){
      if (typeof value !== "string") problem("must be text");
      const n = Array.from(value).length;
      if (n < rule.minLength || n > rule.maxLength) problem("has an invalid length");
      if (rule.pattern){
        if (!patterns.has(rule.pattern)) patterns.set(rule.pattern, new RegExp(rule.pattern));
        if (!patterns.get(rule.pattern).test(value)) problem("has the wrong format");
      }
      if (rule.format === "date-time"){
        const time = new Date(value.slice(0,19) + "Z");
        if (value.startsWith("0000") || isNaN(time) || time.toISOString().slice(0,19) !== value.slice(0,19))
          problem("must be a valid UTC date and time");
      }
    }
    if (rule.type === "null" && value !== null) problem("must be null");
    if (rule.type === "integer" && (!Number.isSafeInteger(value) || value < rule.minimum))
      problem("must be a positive integer within the supported range");
    if (rule.type === "array" && !Array.isArray(value)) problem("must be a list");
    if (Array.isArray(value)){
      if (value.length < rule.minItems || value.length > rule.maxItems) problem("has the wrong number of entries");
      if (rule.uniqueItems && new Set(value).size !== value.length) problem("contains duplicates");
      if (rule.items) value.forEach((item,i) => check(item,rule.items,path+"["+i+"]"));
    }
    if (rule.type === "object" && !object(value)) problem("must be an object");
    if (object(value)){
      if (Object.keys(value).length < rule.minProperties) problem("needs more entries");
      for (const key of rule.required || []) if (!own(value,key)) problem("is missing " + key);
      for (const [key,entry] of Object.entries(value)){
        if (rule.propertyNames) check(key,rule.propertyNames,path+" identifier");
        const spec = own(rule.properties || {}, key) ? rule.properties[key] : rule.additionalProperties;
        if (spec === false) problem("contains an unexpected field");
        if (spec) check(entry,spec,path+"."+key);
      }
    }
    for (const condition of rule.allOf || []){
      const branch = matches(condition.if) ? condition.then : condition.else;
      if (branch) check(value,branch,path);
    }
  }

  // Preserve the draft's microsecond precision when comparing UTC timestamps.
  const utc = value => value.slice(0,19) + (value.slice(20,-1) || "").padEnd(6,"0");
  function validate(doc){
    requireField(doc?.schema_version === schema.properties.schema_version.const,
      "Choose a unified JSON report using schema " + schema.properties.schema_version.const + " or a saved control JSON file.");
    check(doc,schema,"Report");
    const {sources,controls,evidence,activities} = doc;
    const issued = utc(doc.generated_at_utc), locators = new Set();
    for (const [id,src] of Object.entries(sources))
      requireField(utc(src.captured_at_utc) <= issued,"Source " + id + " was captured after report generation.");
    for (const [id,e] of Object.entries(evidence)){
      requireField(own(sources,e.source_id), "Unknown source for evidence " + id + ".");
      requireField(e.control_id === null || own(controls,e.control_id), "Unknown control for evidence " + id + ".");
      const key = JSON.stringify([sources[e.source_id].sha256,e.record_id,e.endpoint_id,e.control_id]);
      requireField(!locators.has(key),"Duplicate source record at " + id + ".");
      locators.add(key);
    }
    const seen = new Set(), operations = new Map(), names = new Map();
    for (const [idx,a] of activities.entries()){
      const {operation_id:op,endpoint_id:host,scenario_id:scenario} = a;
      const key = JSON.stringify([op,host,a.step_id]);
      const verify = (ok,reason) => requireField(ok,"Activity " + (idx+1) + " " + reason + ".");
      verify(!seen.has(key),"duplicates an operation, endpoint and step");
      seen.add(key);
      verify(!operations.has(op) || operations.get(op) === scenario,"assigns an operation to multiple scenarios");
      verify(!names.has(scenario) || names.get(scenario) === a.scenario_name,"has a conflicting scenario name");
      operations.set(op,scenario);
      names.set(scenario,a.scenario_name);
      const start = utc(a.window_start_utc), end = utc(a.window_end_utc);
      verify(start <= end && end <= issued,"has an invalid review interval");
      verify(a.activity_at_utc === null || (start <= utc(a.activity_at_utc) && utc(a.activity_at_utc) <= end),
        "falls outside its review interval");
      verify(Object.keys(a.results).length === Object.keys(controls).length &&
        Object.keys(controls).every(id => own(a.results,id)),"needs one result for each declared control");
      function links(refs,owner,kinds){
        for (const ref of refs){
          verify(own(evidence,ref),"references missing evidence " + ref);
          const record = evidence[ref];
          verify(record.endpoint_id === host && record.control_id === owner && kinds.includes(record.kind),
            "has a mismatched endpoint, control or evidence type at " + ref);
        }
      }
      links(a.activity_refs,null,["activity"]);
      for (const [control,r] of Object.entries(a.results)){
        links(r.alert_refs,control,["alert"]);
        links(r.telemetry_refs,control,["telemetry","indicator"]);
        links(r.coverage_refs,control,["coverage"]);
      }
    }
    return doc;
  }

  const meta = ["schema_version","data_kind","evaluation_id","evaluation_name","revision","generated_at_utc"];
  const shared = ["scenario_id","scenario_name","operation_id","endpoint_id","step_id","step_name","category",
    "technique_ids","window_start_utc","window_end_utc","activity_at_utc","activity_status","activity_refs"];
  const fields = ["outcome","alert_coverage","telemetry_status","alert_refs","telemetry_refs","coverage_refs","source_label","notes"];
  const columns = [...meta,...shared,"control_id","control_name",...fields];
  const evidenceColumns = ["schema_version","data_kind","evaluation_id","revision","evidence_id","endpoint_id",
    "control_id","kind","recorded_at_utc","source_id","record_id","file_name","sha256","captured_at_utc"];
  function observations(doc){
    const header = Object.fromEntries(meta.map(k => [k,doc[k]]));
    return doc.activities.flatMap(({results,...activity}) => Object.keys(results).sort().map(id => ({
      ...header,...activity,control_id:id,control_name:doc.controls[id],...results[id]
    })));
  }
  const references = row => [...row.activity_refs,...row.alert_refs,...row.telemetry_refs,...row.coverage_refs];
  function evidenceRows(doc,rows){
    const ids = rows === null ? Object.keys(doc.evidence) : new Set(rows.flatMap(references));
    return Array.from(ids).sort().map(id => {
      const e = doc.evidence[id];
      return {schema_version:doc.schema_version,data_kind:doc.data_kind,evaluation_id:doc.evaluation_id,
        revision:doc.revision,evidence_id:id,...e,...doc.sources[e.source_id]};
    });
  }

  function csv(fields,rows){
    function cell(value){
      let s = Array.isArray(value) ? JSON.stringify(value) : String(value ?? "");
      if (/^[\t\n\r']|^\s*[=+@-]/.test(s)) s = "'" + s;
      return /[",\n\r]/.test(s) ? '"' + s.replaceAll('"','""') + '"' : s;
    }
    const lines = rows.map(row => fields.map(k => cell(row[k])).join(","));
    return "\ufeff" + [fields.join(","),...lines,""].join("\r\n");
  }
  return {schema,parse,validate,columns,evidenceColumns,observations,evidenceRows,references,csv};
})();
