/* TechnoLabs Pro — Staff Schedule & Employee Directory Import Engine (PDF / Excel .xlsx / .xls / .csv)
 * Strictly non-destructive: appends new rows and file attachments without deleting existing records.
 */
(function (globalScope) {
  "use strict";

  var MAX_IMPORT_ROWS = 500;
  var MAX_INLINE_FILE_BYTES = 350 * 1024;
  var MAX_TOTAL_INLINE_BYTES = 1200 * 1024;
  var IDB_NAME = "technolab_schedule_files_v1";
  var IDB_STORE = "files";

  var ARABIC_INDIC_MAP = {
    "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4",
    "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9",
    "۰": "0", "۱": "1", "۲": "2", "۳": "3", "۴": "4",
    "۵": "5", "۶": "6", "۷": "7", "۸": "8", "۹": "9"
  };

  var DEFAULT_ROLE_PERMS = {
    admin: [
      "manage_inventory", "devices_maint", "critical_results", "smart_audit",
      "edit_ranges", "fridges_temp", "suppliers_mgmt", "shifts_edit",
      "approve_shifts", "policies_mgmt", "admin_reports", "annual_reports_mgmt"
    ],
    director: [
      "manage_inventory", "devices_maint", "critical_results",
      "approve_shifts", "policies_mgmt", "suppliers_mgmt"
    ],
    supervisor: [
      "manage_inventory", "devices_maint", "critical_results",
      "smart_audit", "fridges_temp", "shifts_edit", "approve_shifts"
    ],
    head_section: [
      "manage_inventory", "devices_maint", "critical_results",
      "smart_audit", "fridges_temp", "shifts_edit", "policies_mgmt"
    ],
    staff: ["manage_inventory", "devices_maint", "critical_results", "fridges_temp"]
  };

  function normalizeDigits(input) {
    return String(input == null ? "" : input).replace(/[٠-٩۰-۹]/g, function (ch) {
      return ARABIC_INDIC_MAP[ch] || ch;
    });
  }

  function normalizeHeader(cell) {
    return normalizeDigits(cell)
      .toLowerCase()
      .replace(/[\u064B-\u065F\u0640]/g, "")
      .replace(/[^\p{L}\p{N}\s/%_-]+/gu, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function normalizeLookupKey(text) {
    return normalizeDigits(text)
      .toLowerCase()
      .replace(/[\u064B-\u065F\u0640]/g, "")
      .replace(/\s+/g, " ")
      .trim();
  }

  function detectFileKind(fileName, mimeType) {
    var lower = String(fileName || "").toLowerCase().trim();
    var mime = String(mimeType || "").toLowerCase().trim();
    if (lower.endsWith(".pdf") || mime === "application/pdf") return "pdf";
    if (
      lower.endsWith(".xlsx") ||
      lower.endsWith(".xls") ||
      lower.endsWith(".csv") ||
      lower.endsWith(".tsv") ||
      lower.endsWith(".xlsm") ||
      mime.indexOf("spreadsheet") !== -1 ||
      mime.indexOf("excel") !== -1 ||
      mime === "text/csv" ||
      mime === "text/tab-separated-values"
    ) {
      return "excel";
    }
    return "unknown";
  }

  function decodeSpreadsheetText(bytes) {
    var utf8 = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    if (utf8.indexOf("\uFFFD") !== -1) {
      try {
        var arabicAnsi = new TextDecoder("windows-1256", { fatal: false }).decode(bytes);
        var utf8Bad = (utf8.match(/\uFFFD/g) || []).length;
        var ansiBad = (arabicAnsi.match(/\uFFFD/g) || []).length;
        if (ansiBad < utf8Bad) return arabicAnsi;
      } catch (e) {}
    }
    return utf8;
  }

  function detectCsvDelimiter(csvText) {
    var lines = String(csvText || "").replace(/^\uFEFF/, "").split(/\r?\n/);
    var firstNonEmpty = "";
    for (var k = 0; k < lines.length; k += 1) {
      if (lines[k].trim().length > 0) {
        firstNonEmpty = lines[k];
        break;
      }
    }
    if (!firstNonEmpty) return ",";

    var commas = 0;
    var semicolons = 0;
    var tabs = 0;
    var inQuotes = false;
    for (var i = 0; i < firstNonEmpty.length; i += 1) {
      var ch = firstNonEmpty[i];
      if (ch === '"') {
        inQuotes = !inQuotes;
      } else if (!inQuotes) {
        if (ch === ",") commas += 1;
        else if (ch === ";") semicolons += 1;
        else if (ch === "\t") tabs += 1;
      }
    }
    if (tabs > commas && tabs > semicolons) return "\t";
    return semicolons > commas ? ";" : ",";
  }

  function parseCsvRows(csvText) {
    var clean = String(csvText == null ? "" : csvText).replace(/^\uFEFF/, "");
    if (!clean.trim()) return [];

    var delimiter = detectCsvDelimiter(clean);
    var rows = [];
    var row = [];
    var field = "";
    var inQuotes = false;

    for (var i = 0; i < clean.length; i += 1) {
      var ch = clean[i];
      var next = clean[i + 1];

      if (inQuotes) {
        if (ch === '"') {
          if (next === '"') {
            field += '"';
            i += 1;
          } else {
            inQuotes = false;
          }
        } else {
          field += ch;
        }
        continue;
      }

      if (ch === '"') {
        inQuotes = true;
      } else if (ch === delimiter) {
        row.push(field.trim());
        field = "";
      } else if (ch === "\r" && next === "\n") {
        row.push(field.trim());
        if (row.some(function (c) { return c.length > 0; })) rows.push(row);
        row = [];
        field = "";
        i += 1;
      } else if (ch === "\n" || ch === "\r") {
        row.push(field.trim());
        if (row.some(function (c) { return c.length > 0; })) rows.push(row);
        row = [];
        field = "";
      } else {
        field += ch;
      }
    }

    row.push(field.trim());
    if (row.some(function (c) { return c.length > 0; })) rows.push(row);
    return rows;
  }

  function unescapeXmlEntities(str) {
    return String(str || "")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&#x([0-9a-fA-F]+);/g, function (_, hex) {
        var code = parseInt(hex, 16);
        return isFinite(code) ? String.fromCodePoint(code) : "";
      })
      .replace(/&#([0-9]+);/g, function (_, dec) {
        var code = parseInt(dec, 10);
        return isFinite(code) ? String.fromCodePoint(code) : "";
      })
      .replace(/&amp;/g, "&");
  }

  function columnLettersToIndex(letters) {
    var idx = 0;
    var upper = String(letters || "").toUpperCase();
    for (var i = 0; i < upper.length; i += 1) {
      idx = idx * 26 + (upper.charCodeAt(i) - 64);
    }
    return idx - 1;
  }

  async function decompressBytes(compressed, format) {
    if (typeof DecompressionStream !== "function") {
      throw new Error("DECOMPRESSION_STREAM_UNAVAILABLE");
    }
    var ds = new DecompressionStream(format);
    var writer = ds.writable.getWriter();
    var writePromise = writer.write(new Uint8Array(compressed)).then(function () {
      return writer.close();
    });
    var reader = ds.readable.getReader();
    var chunks = [];
    var total = 0;
    try {
      while (true) {
        var res = await reader.read();
        if (res.done) break;
        if (res.value) {
          chunks.push(res.value);
          total += res.value.byteLength;
        }
      }
      await writePromise;
    } catch (err) {
      writePromise.catch(function () {});
      throw err;
    }
    var out = new Uint8Array(total);
    var offset = 0;
    for (var i = 0; i < chunks.length; i += 1) {
      out.set(chunks[i], offset);
      offset += chunks[i].byteLength;
    }
    return out;
  }

  function readUint16LE(bytes, offset) {
    return bytes[offset] | (bytes[offset + 1] << 8);
  }

  function readUint32LE(bytes, offset) {
    return (
      (bytes[offset] |
        (bytes[offset + 1] << 8) |
        (bytes[offset + 2] << 16) |
        (bytes[offset + 3] << 24)) >>>
      0
    );
  }

  async function extractZipEntries(zipBytes) {
    var entries = new Map();
    if (!zipBytes || zipBytes.byteLength < 22) return entries;

    var minPos = Math.max(0, zipBytes.byteLength - 65557);
    var eocdOffset = -1;
    for (var pos = zipBytes.byteLength - 22; pos >= minPos; pos -= 1) {
      if (
        zipBytes[pos] === 0x50 &&
        zipBytes[pos + 1] === 0x4b &&
        zipBytes[pos + 2] === 0x05 &&
        zipBytes[pos + 3] === 0x06
      ) {
        eocdOffset = pos;
        break;
      }
    }
    if (eocdOffset < 0) return entries;

    var cdCount = readUint16LE(zipBytes, eocdOffset + 10);
    var cdOffset = readUint32LE(zipBytes, eocdOffset + 16);
    var decoder = new TextDecoder("utf-8");

    var cursor = cdOffset;
    for (var i = 0; i < cdCount && cursor + 46 <= zipBytes.byteLength; i += 1) {
      if (readUint32LE(zipBytes, cursor) !== 0x02014b50) break;
      var compressionMethod = readUint16LE(zipBytes, cursor + 10);
      var compressedSize = readUint32LE(zipBytes, cursor + 20);
      var nameLen = readUint16LE(zipBytes, cursor + 28);
      var extraLen = readUint16LE(zipBytes, cursor + 30);
      var commentLen = readUint16LE(zipBytes, cursor + 32);
      var localHeaderOffset = readUint32LE(zipBytes, cursor + 42);

      var fileName = decoder.decode(zipBytes.subarray(cursor + 46, cursor + 46 + nameLen));
      cursor += 46 + nameLen + extraLen + commentLen;

      if (fileName.endsWith("/") || localHeaderOffset + 30 > zipBytes.byteLength) continue;
      if (readUint32LE(zipBytes, localHeaderOffset) !== 0x04034b50) continue;

      var localNameLen = readUint16LE(zipBytes, localHeaderOffset + 26);
      var localExtraLen = readUint16LE(zipBytes, localHeaderOffset + 28);
      var dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
      var dataEnd = dataStart + compressedSize;
      if (dataEnd > zipBytes.byteLength) continue;

      var rawSlice = zipBytes.subarray(dataStart, dataEnd);
      if (compressionMethod === 0) {
        entries.set(fileName, rawSlice);
      } else if (compressionMethod === 8) {
        try {
          var inflated = await decompressBytes(rawSlice, "deflate-raw");
          entries.set(fileName, inflated);
        } catch (e) {}
      }
    }
    return entries;
  }

  function parseSharedStringsXml(xml) {
    var strings = [];
    var siRe = /<si\b[^>]*>([\s\S]*?)<\/si>/gi;
    var siMatch;
    while ((siMatch = siRe.exec(xml)) !== null) {
      var inner = siMatch[1];
      var tRe = /<t\b[^>]*>([\s\S]*?)<\/t>/gi;
      var tMatch;
      var combined = "";
      while ((tMatch = tRe.exec(inner)) !== null) {
        combined += unescapeXmlEntities(tMatch[1]);
      }
      strings.push(combined);
    }
    return strings;
  }

  function parseWorksheetXml(xml, sharedStrings) {
    var rows = [];
    var rowRe = /<row\b[^>]*>([\s\S]*?)<\/row>/gi;
    var rowMatch;
    while ((rowMatch = rowRe.exec(xml)) !== null) {
      var rowInner = rowMatch[1];
      var cells = [];
      var cellRe = /<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/gi;
      var cellMatch;
      var fallbackCol = 0;

      while ((cellMatch = cellRe.exec(rowInner)) !== null) {
        var attrs = cellMatch[1] || "";
        var body = cellMatch[2] || "";
        var refMatch = attrs.match(/\br\s*=\s*"([A-Za-z]+)\d+"/i);
        var colIdx = refMatch ? columnLettersToIndex(refMatch[1]) : fallbackCol;
        fallbackCol = colIdx + 1;

        var typeMatch = attrs.match(/\bt\s*=\s*"([^"]+)"/i);
        var cellType = typeMatch ? typeMatch[1] : "";

        var value = "";
        if (cellType === "inlineStr") {
          var tRe = /<t\b[^>]*>([\s\S]*?)<\/t>/gi;
          var tMatch;
          while ((tMatch = tRe.exec(body)) !== null) {
            value += unescapeXmlEntities(tMatch[1]);
          }
        } else {
          var vMatch = body.match(/<v\b[^>]*>([\s\S]*?)<\/v>/i);
          var rawVal = vMatch ? unescapeXmlEntities(vMatch[1]) : "";
          if (cellType === "s") {
            var idx = parseInt(rawVal, 10);
            value = isFinite(idx) && idx >= 0 && idx < sharedStrings.length ? sharedStrings[idx] : "";
          } else if (cellType === "b") {
            value = rawVal === "1" ? "TRUE" : "FALSE";
          } else {
            value = rawVal;
          }
        }

        while (cells.length < colIdx) cells.push("");
        cells[colIdx] = value.trim();
      }

      if (cells.some(function (c) { return c.length > 0; })) {
        rows.push(cells);
      }
    }
    return rows;
  }

  async function parseXlsxBytes(bytes) {
    var entries = await extractZipEntries(bytes);
    var decoder = new TextDecoder("utf-8");

    var sharedStringsBytes = entries.get("xl/sharedStrings.xml");
    var sharedStrings = sharedStringsBytes ? parseSharedStringsXml(decoder.decode(sharedStringsBytes)) : [];

    var sheetEntries = [];
    var wbBytes = entries.get("xl/workbook.xml");
    var relsBytes = entries.get("xl/_rels/workbook.xml.rels");

    if (wbBytes && relsBytes) {
      var wbXml = decoder.decode(wbBytes);
      var relsXml = decoder.decode(relsBytes);
      var relMap = new Map();
      var relRe = /<Relationship\b([^>]+)\/?>/gi;
      var relMatch;
      while ((relMatch = relRe.exec(relsXml)) !== null) {
        var attrs = relMatch[1];
        var idM = attrs.match(/\bId\s*=\s*"([^"]+)"/i);
        var targetM = attrs.match(/\bTarget\s*=\s*"([^"]+)"/i);
        if (idM && targetM) {
          var target = targetM[1].replace(/^\/+/, "");
          relMap.set(idM[1], target.indexOf("xl/") === 0 ? target : "xl/" + target);
        }
      }

      var sheetRe = /<sheet\b([^>]+)\/?>/gi;
      var sMatch;
      while ((sMatch = sheetRe.exec(wbXml)) !== null) {
        var sAttrs = sMatch[1];
        var nameM = sAttrs.match(/\bname\s*=\s*"([^"]+)"/i);
        var ridM = sAttrs.match(/\br:id\s*=\s*"([^"]+)"/i);
        var targetPath = ridM ? relMap.get(ridM[1]) : null;
        if (targetPath && entries.has(targetPath)) {
          sheetEntries.push({
            name: nameM ? unescapeXmlEntities(nameM[1]) : targetPath,
            path: targetPath
          });
        }
      }
    }

    if (sheetEntries.length === 0) {
      var fallbackPaths = Array.from(entries.keys())
        .filter(function (k) { return /^xl\/worksheets\/sheet\d+\.xml$/i.test(k); })
        .sort();
      for (var p = 0; p < fallbackPaths.length; p += 1) {
        sheetEntries.push({
          name: fallbackPaths[p].replace(/^xl\/worksheets\/|\.xml$/gi, ""),
          path: fallbackPaths[p]
        });
      }
    }

    var allRows = [];
    var sheetNames = [];
    for (var s = 0; s < sheetEntries.length; s += 1) {
      var sheetBytes = entries.get(sheetEntries[s].path);
      if (!sheetBytes) continue;
      var sheetRows = parseWorksheetXml(decoder.decode(sheetBytes), sharedStrings);
      if (sheetRows.length > 0) {
        sheetNames.push(sheetEntries[s].name);
        if (allRows.length > 0 && sheetRows.length > 1) {
          var firstExisting = allRows[0].map(normalizeHeader).join("|");
          var firstNext = sheetRows[0].map(normalizeHeader).join("|");
          if (firstExisting === firstNext) {
            allRows = allRows.concat(sheetRows.slice(1));
            continue;
          }
        }
        allRows = allRows.concat(sheetRows);
      }
    }

    return {
      format: "xlsx",
      rows: allRows,
      sheetNames: sheetNames,
      warnings: allRows.length === 0 ? ["لم يتم العثور على صفوف بيانات قابلة للقراءة داخل ملف الإكسل (.xlsx)."] : []
    };
  }

  function parseHtmlTableSpreadsheet(html) {
    var rows = [];
    var trRe = /<tr\b[^>]*>([\s\S]*?)<\/tr>/gi;
    var trMatch;
    while ((trMatch = trRe.exec(html)) !== null) {
      var row = [];
      var cellRe = /<t[dh]\b[^>]*>([\s\S]*?)<\/t[dh]>/gi;
      var cellMatch;
      while ((cellMatch = cellRe.exec(trMatch[1])) !== null) {
        var text = unescapeXmlEntities(
          cellMatch[1]
            .replace(/<br\s*\/?>/gi, " ")
            .replace(/<[^>]+>/g, " ")
            .replace(/&nbsp;/gi, " ")
        )
          .replace(/\s+/g, " ")
          .trim();
        row.push(text);
      }
      if (row.some(function (c) { return c.length > 0; })) rows.push(row);
    }
    return rows;
  }

  function parseSpreadsheetMlXml(xml) {
    var rows = [];
    var rowRe = /<Row\b[^>]*>([\s\S]*?)<\/Row>/gi;
    var rowMatch;
    while ((rowMatch = rowRe.exec(xml)) !== null) {
      var row = [];
      var cellRe = /<Cell\b([^>]*?)(?:\/>|>([\s\S]*?)<\/Cell>)/gi;
      var cellMatch;
      var colIdx = 0;
      while ((cellMatch = cellRe.exec(rowMatch[1])) !== null) {
        var attrs = cellMatch[1] || "";
        var body = cellMatch[2] || "";
        var idxMatch = attrs.match(/\bss:Index\s*=\s*"(\d+)"/i);
        if (idxMatch) colIdx = Math.max(0, parseInt(idxMatch[1], 10) - 1);
        var dataMatch = body.match(/<Data\b[^>]*>([\s\S]*?)<\/Data>/i);
        var val = dataMatch ? unescapeXmlEntities(dataMatch[1]).trim() : "";
        while (row.length < colIdx) row.push("");
        row[colIdx] = val;
        colIdx += 1;
      }
      if (row.some(function (c) { return c.length > 0; })) rows.push(row);
    }
    return rows;
  }

  function decodePdfLiteralString(raw) {
    var out = "";
    for (var i = 0; i < raw.length; i += 1) {
      var ch = raw[i];
      if (ch === "\\" && i + 1 < raw.length) {
        var next = raw[i + 1];
        if (next === "n") { out += "\n"; i += 1; }
        else if (next === "r") { out += "\r"; i += 1; }
        else if (next === "t") { out += "\t"; i += 1; }
        else if (next === "(" || next === ")" || next === "\\") { out += next; i += 1; }
        else if (/[0-7]/.test(next)) {
          var octM = raw.slice(i + 1, i + 4).match(/^[0-7]{1,3}/);
          var oct = octM ? octM[0] : next;
          out += String.fromCharCode(parseInt(oct, 8));
          i += oct.length;
        } else {
          out += next;
          i += 1;
        }
      } else {
        out += ch;
      }
    }
    return out;
  }

  function extractTextOperatorsFromPdfStream(streamText) {
    var lines = [];
    var btRe = /BT([\s\S]*?)ET/g;
    var btMatch;
    while ((btMatch = btRe.exec(streamText)) !== null) {
      var block = btMatch[1];
      var parts = [];
      var tokenRe = /\((?:\\.|[^\\()])*\)\s*Tj|\[([\s\S]*?)\]\s*TJ/g;
      var tok;
      while ((tok = tokenRe.exec(block)) !== null) {
        if (tok[1] !== undefined) {
          var subRe = /\(((?:\\.|[^\\()])*)\)/g;
          var sm;
          var joined = "";
          while ((sm = subRe.exec(tok[1])) !== null) {
            joined += decodePdfLiteralString(sm[1]);
          }
          if (joined.trim()) parts.push(joined.trim());
        } else {
          var lit = tok[0].replace(/\)\s*Tj$/, "").slice(1);
          var decoded = decodePdfLiteralString(lit).trim();
          if (decoded) parts.push(decoded);
        }
      }
      if (parts.length > 0) lines.push(parts.join(" "));
    }
    return lines;
  }

  async function extractBasicPdfTextLines(pdfBytes) {
    var latin1 = new TextDecoder("latin1").decode(pdfBytes);
    var collected = [];
    var streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
    var match;
    while ((match = streamRe.exec(latin1)) !== null) {
      var headerSlice = latin1.slice(Math.max(0, match.index - 220), match.index);
      var bodyStart = match.index + match[0].indexOf("\n") + 1;
      var rawBodyStr = match[1];
      var decodedStream = rawBodyStr;

      if (/\/FlateDecode\b/i.test(headerSlice)) {
        var sliceBytes = pdfBytes.subarray(bodyStart, bodyStart + rawBodyStr.length);
        try {
          var inflated = await decompressBytes(sliceBytes, "deflate");
          decodedStream = new TextDecoder("utf-8", { fatal: false }).decode(inflated);
        } catch (e) {
          continue;
        }
      }

      var lines = extractTextOperatorsFromPdfStream(decodedStream);
      for (var i = 0; i < lines.length; i += 1) {
        var cleaned = lines[i].replace(/[\r\n]+/g, " ").trim();
        if (cleaned.length >= 2) collected.push(cleaned);
      }
    }
    return collected;
  }

  async function parseTabularFileBytes(bytes, fileName, mimeType) {
    if (!bytes || bytes.byteLength === 0) {
      return { format: "unknown", rows: [], sheetNames: [], warnings: ["الملف فارغ."] };
    }

    var isZip =
      bytes.byteLength >= 4 &&
      bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
    if (isZip) return parseXlsxBytes(bytes);

    var isPdf =
      bytes.byteLength >= 5 &&
      bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46 && bytes[4] === 0x2d;
    if (isPdf || detectFileKind(fileName, mimeType) === "pdf") {
      var lines = await extractBasicPdfTextLines(bytes);
      var pdfRows = lines
        .map(function (line) {
          return line.split(/\t|\s{2,}|\s*\|\s*/).map(function (c) { return c.trim(); }).filter(Boolean);
        })
        .filter(function (r) { return r.length >= 2; });
      return {
        format: "pdf_text",
        rows: pdfRows,
        sheetNames: ["PDF"],
        warnings: pdfRows.length === 0
          ? ["تعذر استخراج نص جدولي محلياً من ملف PDF؛ سيتم حفظ الملف الأصلي مرفقاً ويمكنك الاعتماد على الذكاء الاصطناعي عند توفره."]
          : []
      };
    }

    var isOle2 =
      bytes.byteLength >= 8 &&
      bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0 &&
      bytes[4] === 0xa1 && bytes[5] === 0xb1 && bytes[6] === 0x1a && bytes[7] === 0xe1;
    if (isOle2) {
      return {
        format: "legacy_binary_xls",
        rows: [],
        sheetNames: [],
        warnings: [
          "هذا الملف بصيغة Excel القديمة الثنائية (.xls 97-2003). يمكنك إرفاقه مباشرة في مكتبة الجداول للعرض والتحميل، أو حفظه بصيغة (.xlsx أو .csv) لاستخراج الصفوف تلقائياً."
        ]
      };
    }

    var text = decodeSpreadsheetText(bytes);
    var trimmed = text.trim();

    if (/<table\b/i.test(trimmed) && /<tr\b/i.test(trimmed)) {
      return { format: "xls_html", rows: parseHtmlTableSpreadsheet(trimmed), sheetNames: ["Excel HTML"], warnings: [] };
    }
    if (/<Workbook\b/i.test(trimmed) && /<Row\b/i.test(trimmed)) {
      return { format: "xls_xml", rows: parseSpreadsheetMlXml(trimmed), sheetNames: ["Excel XML"], warnings: [] };
    }
    return { format: "csv", rows: parseCsvRows(trimmed), sheetNames: ["CSV"], warnings: [] };
  }

  function classifyShiftHeader(cell) {
    var h = normalizeHeader(cell);
    if (!h) return null;
    if (
      h === "name" || h === "staff" || h === "employee" || h === "employee name" ||
      h === "staff name" || h === "full name" || h === "technician" ||
      h === "الاسم" || h === "الموظف" || h.indexOf("اسم الموظف") !== -1 ||
      h.indexOf("الموظف / المجموعة") !== -1 || h.indexOf("الموظف المجموعة") !== -1 ||
      h.indexOf("الاسم الكامل") !== -1
    ) return "name";

    if (
      h === "emp_id" || h === "emp id" || h === "employee id" || h === "staff id" ||
      h === "id" || h === "badge" || h === "badge no" || h === "file no" ||
      h.indexOf("الرقم الوظيفي") !== -1 || h.indexOf("رقم الموظف") !== -1 || h === "الرقم"
    ) return "emp_id";

    if (
      h === "period" || h === "shift" || h === "shift time" || h === "timing" ||
      h === "time" || h === "duty" || h === "الشفت" || h === "الفترة" ||
      h === "الوردية" || h === "الوقت" || h.indexOf("الشفت والاو") !== -1 ||
      h.indexOf("الشفت والأو") !== -1 || h.indexOf("وقت الشفت") !== -1 ||
      h.indexOf("فترة العمل") !== -1 || h.indexOf("المناوبة") !== -1
    ) return "period";

    if (
      h === "bench" || h === "section" || h === "department" || h === "dept" ||
      h === "area" || h === "unit" || h === "location" || h === "القسم" ||
      h === "المحطة" || h === "المهمة" || h.indexOf("القسم المكلف") !== -1 ||
      h.indexOf("القسم وال") !== -1 || h.indexOf("نقطة العمل") !== -1
    ) return "bench";

    if (
      h === "days" || h === "day" || h === "date" || h === "dates" || h === "week" ||
      h === "الأيام" || h === "الايام" || h === "أيام العمل" || h === "ايام العمل" ||
      h === "التاريخ" || h === "اليوم"
    ) return "days";

    return null;
  }

  var WEEKDAY_HEADER_RE =
    /^(?:sun(?:day)?|mon(?:day)?|tue(?:sday)?|wed(?:nesday)?|thu(?:rsday)?|fri(?:day)?|sat(?:urday)?|الأحد|الاحد|الإثنين|الاثنين|الثلاثاء|الأربعاء|الاربعاء|الخميس|الجمعة|السبت)$/i;

  function isDayColumnHeader(cell) {
    var clean = normalizeDigits(cell).trim();
    if (!clean) return false;
    if (/^\d{1,2}$/.test(clean)) {
      var n = parseInt(clean, 10);
      return n >= 1 && n <= 31;
    }
    if (/^\d{1,2}[/-]\d{1,2}(?:[/-]\d{2,4})?$/.test(clean)) return true;
    var firstWord = clean.split(/\s+/)[0] || "";
    return WEEKDAY_HEADER_RE.test(clean) || WEEKDAY_HEADER_RE.test(firstWord);
  }

  var OFF_SHIFT_CELL_RE =
    /^(?:-|–|—|off|day\s*off|rest|leave|al|sl|vl|vac|vacation|إجازة|اجازة|راحة|عطلة|غائب|مرضية|سنوية)$/i;

  function expandMatrixShiftCode(code) {
    var raw = String(code || "").trim();
    var upper = raw.toUpperCase();
    if (upper === "M" || upper === "AM" || upper === "MORNING" || upper === "D" || upper === "DAY") {
      return "صباحي (07:30 - 15:30)";
    }
    if (upper === "E" || upper === "EV" || upper === "PM" || upper === "EVENING" || upper === "A" || upper === "AFTERNOON") {
      return "مسائي (15:30 - 23:30)";
    }
    if (upper === "N" || upper === "NIGHT" || upper === "MN") {
      return "ليلي (23:30 - 07:30)";
    }
    if (upper === "OC" || upper === "ONCALL" || upper === "ON-CALL") {
      return "مناوبة استدعاء (On-Call)";
    }
    return raw;
  }

  function buildStaffEmpIdLookup(existingStaff) {
    var map = new Map();
    var list = Array.isArray(existingStaff) ? existingStaff : [];
    for (var i = 0; i < list.length; i += 1) {
      var member = list[i];
      if (!member || !member.name || !member.emp_id) continue;
      map.set(normalizeLookupKey(member.name), normalizeDigits(member.emp_id).trim());
    }
    return map;
  }

  function parseShiftRowsFromGrid(rows, existingStaff) {
    var warnings = [];
    if (!Array.isArray(rows) || rows.length === 0) {
      return { candidates: [], warnings: ["لا توجد صفوف في الملف."], mode: "tabular" };
    }

    var staffLookup = buildStaffEmpIdLookup(existingStaff || []);
    var headerRowIdx = -1;
    var colMap = {};
    var dayCols = [];

    for (var r = 0; r < Math.min(rows.length, 10); r += 1) {
      var candidateRow = rows[r] || [];
      var mapped = {};
      var daysFound = [];
      for (var cIdx = 0; cIdx < candidateRow.length; cIdx += 1) {
        var key = classifyShiftHeader(candidateRow[cIdx]);
        if (key && mapped[key] === undefined) {
          mapped[key] = cIdx;
        } else if (isDayColumnHeader(candidateRow[cIdx])) {
          daysFound.push({ idx: cIdx, label: normalizeDigits(candidateRow[cIdx]).trim() });
        }
      }
      if (mapped.name !== undefined && daysFound.length >= 4) {
        headerRowIdx = r;
        colMap = mapped;
        dayCols = daysFound;
        break;
      }
      if (mapped.name !== undefined && Object.keys(mapped).length >= 2) {
        headerRowIdx = r;
        colMap = mapped;
        dayCols = [];
        break;
      }
    }

    if (headerRowIdx >= 0 && dayCols.length >= 4) {
      var matrixCandidates = [];
      for (var mr = headerRowIdx + 1; mr < rows.length && matrixCandidates.length < MAX_IMPORT_ROWS; mr += 1) {
        var mRow = rows[mr] || [];
        var mName = String(mRow[colMap.name] || "").trim();
        if (!mName || mName.length < 2) continue;

        var mEmpId = colMap.emp_id !== undefined ? normalizeDigits(mRow[colMap.emp_id] || "").trim() : "";
        if (!mEmpId) mEmpId = staffLookup.get(normalizeLookupKey(mName)) || "-";
        var mBench = (colMap.bench !== undefined ? String(mRow[colMap.bench] || "").trim() : "") || "Core Lab";

        var daysByPeriod = new Map();
        for (var d = 0; d < dayCols.length; d += 1) {
          var cellVal = String(mRow[dayCols[d].idx] || "").trim();
          if (!cellVal || OFF_SHIFT_CELL_RE.test(cellVal)) continue;
          var periodLabel = expandMatrixShiftCode(cellVal);
          var list = daysByPeriod.get(periodLabel) || [];
          list.push(dayCols[d].label);
          daysByPeriod.set(periodLabel, list);
        }

        daysByPeriod.forEach(function (dayList, period) {
          if (matrixCandidates.length >= MAX_IMPORT_ROWS) return;
          matrixCandidates.push({
            name: mName,
            emp_id: mEmpId || "-",
            period: period,
            bench: mBench,
            days: dayList.join("، ")
          });
        });
      }
      return { candidates: matrixCandidates, warnings: warnings, mode: "matrix" };
    }

    var startRow = headerRowIdx >= 0 ? headerRowIdx + 1 : 0;
    if (headerRowIdx < 0) {
      colMap = { name: 0, emp_id: 1, period: 2, bench: 3, days: 4 };
      var first = (rows[0] || []).map(normalizeHeader).join(" ");
      if (first.indexOf("name") !== -1 || first.indexOf("الموظف") !== -1 || first.indexOf("الاسم") !== -1 || first.indexOf("الشفت") !== -1) {
        startRow = 1;
      }
    }

    var candidates = [];
    for (var tr = startRow; tr < rows.length && candidates.length < MAX_IMPORT_ROWS; tr += 1) {
      var row = rows[tr] || [];
      var name = String(colMap.name !== undefined ? row[colMap.name] || "" : "").trim();
      if (!name || name.length < 2) continue;
      var normName = normalizeHeader(name);
      if (normName === "name" || normName === "الموظف" || normName === "الاسم" || normName === "الإجمالي" || normName === "total") {
        continue;
      }

      var empId = colMap.emp_id !== undefined ? normalizeDigits(row[colMap.emp_id] || "").trim() : "";
      if (!empId) empId = staffLookup.get(normalizeLookupKey(name)) || "-";
      var period = (colMap.period !== undefined ? normalizeDigits(row[colMap.period] || "").trim() : "") || "صباحي (07:30 - 15:30)";
      var bench = (colMap.bench !== undefined ? String(row[colMap.bench] || "").trim() : "") || "Core Lab";
      var days = (colMap.days !== undefined ? normalizeDigits(row[colMap.days] || "").trim() : "") || "الأحد - الخميس";

      candidates.push({
        name: name,
        emp_id: empId || "-",
        period: period,
        bench: bench,
        days: days
      });
    }

    return { candidates: candidates, warnings: warnings, mode: "tabular" };
  }

  function makeShiftFingerprint(sh) {
    return [
      normalizeLookupKey(sh.name || ""),
      normalizeLookupKey(sh.emp_id || ""),
      normalizeLookupKey(sh.period || ""),
      normalizeLookupKey(sh.bench || ""),
      normalizeLookupKey(sh.days || "")
    ].join("|");
  }

  function appendShiftsWithoutDeleting(existingShifts, incomingCandidates, options) {
    var opts = options || {};
    var safeExisting = Array.isArray(existingShifts)
      ? existingShifts.map(function (s) { return Object.assign({}, s); })
      : [];
    var existingKeys = new Set(safeExisting.map(makeShiftFingerprint));
    var staffLookup = buildStaffEmpIdLookup(opts.existingStaff || []);

    var baseId = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
    var previewRows = [];
    var warnings = [];
    var addedCount = 0;
    var duplicateCount = 0;
    var skippedCount = 0;

    var incoming = Array.isArray(incomingCandidates) ? incomingCandidates : [];
    for (var i = 0; i < incoming.length; i += 1) {
      var raw = incoming[i];
      var name = String(raw && raw.name || "").trim();
      if (!name) {
        skippedCount += 1;
        continue;
      }
      var empId = normalizeDigits(raw && raw.emp_id || "").trim();
      if (!empId || empId === "-") {
        empId = staffLookup.get(normalizeLookupKey(name)) || "-";
      }
      var candidate = {
        name: name,
        emp_id: empId || "-",
        period: normalizeDigits(raw && raw.period || "").trim() || "صباحي (07:30 - 15:30)",
        bench: String(raw && raw.bench || "").trim() || "Core Lab",
        days: normalizeDigits(raw && raw.days || "").trim() || "الأحد - الخميس"
      };

      var fp = makeShiftFingerprint(candidate);
      if (existingKeys.has(fp)) {
        duplicateCount += 1;
        previewRows.push(Object.assign({}, candidate, { status: "duplicate" }));
        continue;
      }

      existingKeys.add(fp);
      addedCount += 1;
      previewRows.push(Object.assign({}, candidate, { status: "new" }));
      var newShift = Object.assign({ id: baseId + addedCount, approved: false }, candidate);
      if (opts.sourceFile) newShift.sourceFile = opts.sourceFile;
      safeExisting.push(newShift);
    }

    return {
      shifts: safeExisting,
      addedCount: addedCount,
      duplicateCount: duplicateCount,
      skippedCount: skippedCount,
      existingPreservedCount: Array.isArray(existingShifts) ? existingShifts.length : 0,
      previewRows: previewRows,
      warnings: warnings
    };
  }

  function classifyStaffHeader(cell) {
    var h = normalizeHeader(cell);
    if (!h) return null;
    if (
      h === "name" || h === "full name" || h === "employee" || h === "employee name" ||
      h === "staff name" || h === "الاسم" || h === "الموظف" ||
      h.indexOf("الاسم الكامل") !== -1 || h.indexOf("اسم الموظف") !== -1
    ) return "name";
    if (
      h === "emp_id" || h === "emp id" || h === "employee id" || h === "id" ||
      h === "badge" || h.indexOf("الرقم الوظيفي") !== -1 || h.indexOf("رقم الموظف") !== -1
    ) return "emp_id";
    if (
      h === "phone" || h === "mobile" || h === "tel" || h === "whatsapp" ||
      h.indexOf("الجوال") !== -1 || h.indexOf("الهاتف") !== -1 || h.indexOf("رقم الجوال") !== -1
    ) return "phone";
    if (h === "email" || h === "e-mail" || h.indexOf("البريد") !== -1) return "email";
    if (h === "section" || h === "department" || h === "dept" || h === "unit" || h === "القسم") return "section";
    if (
      h === "role" || h === "title" || h === "position" || h === "classification" ||
      h.indexOf("التصنيف") !== -1 || h.indexOf("المسمى") !== -1 || h.indexOf("الدور") !== -1 || h.indexOf("الوظيفة") !== -1
    ) return "role";
    if (h.indexOf("scfhs") !== -1 && h.indexOf("exp") === -1 && h.indexOf("تاريخ") === -1) return "scfhsLicenseNo";
    if (h.indexOf("رقم الهيئة") !== -1 || h.indexOf("رقم التصنيف") !== -1 || h.indexOf("رقم الترخيص") !== -1) return "scfhsLicenseNo";
    if ((h.indexOf("scfhs") !== -1 && h.indexOf("exp") !== -1) || h.indexOf("انتهاء الهيئة") !== -1 || h.indexOf("انتهاء الترخيص") !== -1) return "scfhsExpiry";
    if (h.indexOf("hiring") !== -1 || h.indexOf("hire") !== -1 || h.indexOf("التعيين") !== -1) return "hiring";
    return null;
  }

  function normalizeStaffRole(rawRole) {
    var r = normalizeHeader(rawRole);
    if (r.indexOf("head") !== -1 || r.indexOf("رئيس قسم") !== -1 || r.indexOf("رئيس") !== -1) return "head_section";
    if (r.indexOf("supervisor") !== -1 || r.indexOf("مشرف") !== -1) return "supervisor";
    if (r.indexOf("director") !== -1 || r.indexOf("مدير") !== -1) return "director";
    return "staff";
  }

  function normalizeStaffSection(rawSection) {
    var s = String(rawSection || "").trim();
    var lower = s.toLowerCase();
    if (lower.indexOf("blood") !== -1 || s.indexOf("بنك الدم") !== -1 || s.indexOf("بنك دم") !== -1) return "BLOOD BANK";
    if (lower.indexOf("admin") !== -1 || s.indexOf("إدار") !== -1 || s.indexOf("ادار") !== -1) return "ADMINISTRATION";
    return s || "CORE LAB";
  }

  function parseStaffRowsFromGrid(rows) {
    var warnings = [];
    if (!Array.isArray(rows) || rows.length === 0) {
      return { candidates: [], warnings: ["لا توجد صفوف في الملف."] };
    }

    var headerRowIdx = -1;
    var colMap = {};
    for (var r = 0; r < Math.min(rows.length, 10); r += 1) {
      var row = rows[r] || [];
      var mapped = {};
      for (var c = 0; c < row.length; c += 1) {
        var k = classifyStaffHeader(row[c]);
        if (k && mapped[k] === undefined) mapped[k] = c;
      }
      if (mapped.name !== undefined && Object.keys(mapped).length >= 2) {
        headerRowIdx = r;
        colMap = mapped;
        break;
      }
    }

    var startRow = headerRowIdx >= 0 ? headerRowIdx + 1 : 0;
    if (headerRowIdx < 0) {
      colMap = { name: 0, emp_id: 1, phone: 2, email: 3, section: 4, role: 5 };
      var first = (rows[0] || []).map(normalizeHeader).join(" ");
      if (first.indexOf("name") !== -1 || first.indexOf("الاسم") !== -1 || first.indexOf("الموظف") !== -1) {
        startRow = 1;
      }
    }

    var candidates = [];
    for (var tr = startRow; tr < rows.length && candidates.length < MAX_IMPORT_ROWS; tr += 1) {
      var rowData = rows[tr] || [];
      var name = String(colMap.name !== undefined ? rowData[colMap.name] || "" : "").trim();
      if (!name || name.length < 2) continue;
      var normName = normalizeHeader(name);
      if (normName === "name" || normName === "الاسم" || normName === "الموظف" || normName === "الإجمالي") continue;

      var empId = colMap.emp_id !== undefined ? normalizeDigits(rowData[colMap.emp_id] || "").trim() : "";
      var phone = colMap.phone !== undefined ? normalizeDigits(rowData[colMap.phone] || "").trim() : "-";
      var email = colMap.email !== undefined ? String(rowData[colMap.email] || "").trim() : "-";
      var section = normalizeStaffSection(colMap.section !== undefined ? rowData[colMap.section] || "" : "CORE LAB");
      var role = normalizeStaffRole(colMap.role !== undefined ? rowData[colMap.role] || "" : "staff");
      var scfhsLicenseNo = colMap.scfhsLicenseNo !== undefined ? normalizeDigits(rowData[colMap.scfhsLicenseNo] || "").trim() : "";
      var scfhsExpiry = colMap.scfhsExpiry !== undefined ? normalizeDigits(rowData[colMap.scfhsExpiry] || "").trim() : "";
      var hiring = colMap.hiring !== undefined ? normalizeDigits(rowData[colMap.hiring] || "").trim() : "";

      var item = {
        name: name,
        emp_id: empId || ("EMP-" + (tr + 1)),
        phone: phone || "-",
        email: email || "-",
        section: section,
        role: role
      };
      if (scfhsLicenseNo) item.scfhsLicenseNo = scfhsLicenseNo;
      if (scfhsExpiry) item.scfhsExpiry = scfhsExpiry;
      if (hiring) item.hiring = hiring;
      candidates.push(item);
    }

    return { candidates: candidates, warnings: warnings };
  }

  function appendStaffWithoutDeleting(existingStaff, incomingCandidates, options) {
    var opts = options || {};
    var safeExisting = Array.isArray(existingStaff)
      ? existingStaff.map(function (s) { return Object.assign({}, s); })
      : [];
    var existingEmpIds = new Set();
    var existingNames = new Set();
    safeExisting.forEach(function (s) {
      var idKey = normalizeLookupKey(s.emp_id || "");
      var nameKey = normalizeLookupKey(s.name || "");
      if (idKey) existingEmpIds.add(idKey);
      if (nameKey) existingNames.add(nameKey);
    });

    var baseId = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
    var todayStr = new Date(baseId).toLocaleDateString("en-GB");
    var previewRows = [];
    var warnings = [];
    var addedCount = 0;
    var duplicateCount = 0;
    var skippedCount = 0;

    var incoming = Array.isArray(incomingCandidates) ? incomingCandidates : [];
    for (var i = 0; i < incoming.length; i += 1) {
      var raw = incoming[i];
      var name = String(raw && raw.name || "").trim();
      if (!name) {
        skippedCount += 1;
        continue;
      }
      var empId = normalizeDigits(raw && raw.emp_id || "").trim();
      var normEmpId = normalizeLookupKey(empId);
      var normName = normalizeLookupKey(name);
      var role = normalizeStaffRole(raw && raw.role || "staff");
      var section = normalizeStaffSection(raw && raw.section || "CORE LAB");

      var candidate = {
        name: name,
        emp_id: empId || ("EMP-" + (baseId % 10000) + "-" + (addedCount + 1)),
        phone: normalizeDigits(raw && raw.phone || "").trim() || "-",
        email: String(raw && raw.email || "").trim() || "-",
        section: section,
        role: role,
        hiring: raw && raw.hiring ? normalizeDigits(raw.hiring).trim() : todayStr
      };
      if (raw && raw.scfhsLicenseNo) candidate.scfhsLicenseNo = normalizeDigits(raw.scfhsLicenseNo).trim();
      if (raw && raw.scfhsExpiry) candidate.scfhsExpiry = normalizeDigits(raw.scfhsExpiry).trim();

      var isDup = (normEmpId && normEmpId !== "-" && existingEmpIds.has(normEmpId)) || (!normEmpId && existingNames.has(normName));
      if (isDup) {
        duplicateCount += 1;
        previewRows.push(Object.assign({}, candidate, { status: "duplicate" }));
        continue;
      }

      if (normEmpId && normEmpId !== "-") existingEmpIds.add(normEmpId);
      existingNames.add(normName);
      addedCount += 1;
      previewRows.push(Object.assign({}, candidate, { status: "new" }));

      var member = {
        id: baseId + addedCount,
        name: candidate.name,
        emp_id: candidate.emp_id,
        phone: candidate.phone,
        hiring: candidate.hiring,
        email: candidate.email,
        section: candidate.section,
        role: candidate.role,
        permissions: (DEFAULT_ROLE_PERMS[candidate.role] || DEFAULT_ROLE_PERMS.staff).slice()
      };
      if (candidate.scfhsLicenseNo) member.scfhsLicenseNo = candidate.scfhsLicenseNo;
      if (candidate.scfhsExpiry) member.scfhsExpiry = candidate.scfhsExpiry;
      safeExisting.push(member);
    }

    return {
      staff: safeExisting,
      addedCount: addedCount,
      duplicateCount: duplicateCount,
      skippedCount: skippedCount,
      existingPreservedCount: Array.isArray(existingStaff) ? existingStaff.length : 0,
      previewRows: previewRows,
      warnings: warnings
    };
  }

  function decideAttachmentStorageMode(existingFiles, newFileSizeBytes) {
    if (newFileSizeBytes > MAX_INLINE_FILE_BYTES) return "indexeddb";
    var currentInlineBytes = 0;
    var list = Array.isArray(existingFiles) ? existingFiles : [];
    for (var i = 0; i < list.length; i += 1) {
      var f = list[i];
      if (f && f.storageMode === "inline" && typeof f.dataBase64 === "string") {
        currentInlineBytes += Math.floor((f.dataBase64.length * 3) / 4);
      }
    }
    return currentInlineBytes + newFileSizeBytes <= MAX_TOTAL_INLINE_BYTES ? "inline" : "indexeddb";
  }

  function appendScheduleFileWithoutDeleting(existingFiles, newRecord) {
    var safeExisting = Array.isArray(existingFiles)
      ? existingFiles.map(function (f) { return Object.assign({}, f); })
      : [];
    return [newRecord].concat(safeExisting);
  }

  function buildScheduleExcelTemplate() {
    var header = "الموظف,الرقم الوظيفي,الشفت والأوقات,القسم المكلف به,الأيام";
    var sample1 = '"Jamal Asiri","32726","صباحي (07:30 - 15:30)","HNH ABHA CORE LAB","الأحد - الخميس"';
    var sample2 = '"أحمد القحطاني","34110","مسائي (15:30 - 23:30)","HNH ABHA BLOOD BANK","الأحد - الخميس"';
    return "\uFEFF" + header + "\n" + sample1 + "\n" + sample2 + "\n";
  }

  function buildStaffExcelTemplate() {
    var header = "الاسم الكامل,الرقم الوظيفي,رقم الجوال,البريد الإلكتروني,القسم,التصنيف الوظيفي,رقم الهيئة,انتهاء الهيئة";
    var sample1 = '"سارة العسيري","35201","0551234567","sara@example.com","CORE LAB","staff","19-K-0041234","2028-06-30"';
    var sample2 = '"خالد الشهري","35202","0557654321","khaled@example.com","BLOOD BANK","head_section","18-K-0089123","2027-12-31"';
    return "\uFEFF" + header + "\n" + sample1 + "\n" + sample2 + "\n";
  }

  function bytesToBase64(bytes) {
    var binary = "";
    var chunkSize = 0x8000;
    for (var i = 0; i < bytes.length; i += chunkSize) {
      var chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
      binary += String.fromCharCode.apply(null, Array.from(chunk));
    }
    return btoa(binary);
  }

  function base64ToBlob(base64, mimeType) {
    var clean = String(base64 || "").replace(/^data:[^;]+;base64,/, "");
    var binary = atob(clean);
    var len = binary.length;
    var bytes = new Uint8Array(len);
    for (var i = 0; i < len; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new Blob([bytes], { type: mimeType || "application/octet-stream" });
  }

  function openFilesIdb() {
    return new Promise(function (resolve, reject) {
      if (typeof indexedDB === "undefined") {
        return reject(new Error("INDEXEDDB_UNAVAILABLE"));
      }
      var req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = function (ev) {
        var db = ev.target.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE, { keyPath: "id" });
        }
      };
      req.onsuccess = function (ev) { resolve(ev.target.result); };
      req.onerror = function (ev) { reject(ev.target.error || new Error("IDB_OPEN_FAILED")); };
    });
  }

  async function saveFileBlobToIdb(id, blob, fileName, mimeType) {
    var db = await openFilesIdb();
    return new Promise(function (resolve, reject) {
      var tx = db.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).put({ id: id, blob: blob, fileName: fileName, mimeType: mimeType, savedAt: Date.now() });
      tx.oncomplete = function () { resolve(true); };
      tx.onerror = function () { reject(tx.error || new Error("IDB_WRITE_FAILED")); };
    });
  }

  async function readFileBlobFromIdb(id) {
    var db = await openFilesIdb();
    return new Promise(function (resolve, reject) {
      var tx = db.transaction(IDB_STORE, "readonly");
      var req = tx.objectStore(IDB_STORE).get(id);
      req.onsuccess = function () { resolve(req.result ? req.result.blob : null); };
      req.onerror = function () { reject(req.error || new Error("IDB_READ_FAILED")); };
    });
  }

  globalScope.TechnoLabStaffScheduleImport = {
    MAX_INLINE_FILE_BYTES: MAX_INLINE_FILE_BYTES,
    MAX_TOTAL_INLINE_BYTES: MAX_TOTAL_INLINE_BYTES,
    normalizeDigits: normalizeDigits,
    detectFileKind: detectFileKind,
    decodeSpreadsheetText: decodeSpreadsheetText,
    detectCsvDelimiter: detectCsvDelimiter,
    parseCsvRows: parseCsvRows,
    parseXlsxBytes: parseXlsxBytes,
    extractBasicPdfTextLines: extractBasicPdfTextLines,
    parseTabularFileBytes: parseTabularFileBytes,
    parseShiftRowsFromGrid: parseShiftRowsFromGrid,
    appendShiftsWithoutDeleting: appendShiftsWithoutDeleting,
    parseStaffRowsFromGrid: parseStaffRowsFromGrid,
    appendStaffWithoutDeleting: appendStaffWithoutDeleting,
    decideAttachmentStorageMode: decideAttachmentStorageMode,
    appendScheduleFileWithoutDeleting: appendScheduleFileWithoutDeleting,
    buildScheduleExcelTemplate: buildScheduleExcelTemplate,
    buildStaffExcelTemplate: buildStaffExcelTemplate,
    bytesToBase64: bytesToBase64,
    base64ToBlob: base64ToBlob,
    saveFileBlobToIdb: saveFileBlobToIdb,
    readFileBlobFromIdb: readFileBlobFromIdb
  };
})(typeof window !== "undefined" ? window : globalThis);
