// Offline client-side SVG QR Code generator using @zxing/library (zero external APIs).
import { BrowserQRCodeSvgWriter } from "@zxing/library";

export function renderOtpAuthQrSvg(uri: string, size = 180): string {
  const clean = String(uri || "").trim();
  if (!clean) return "";
  try {
    const writer = new BrowserQRCodeSvgWriter();
    const svgEl = writer.write(clean, size, size);
    svgEl.setAttribute("width", String(size));
    svgEl.setAttribute("height", String(size));
    svgEl.setAttribute("viewBox", `0 0 ${size} ${size}`);
    svgEl.style.background = "#ffffff";
    svgEl.style.borderRadius = "12px";
    return svgEl.outerHTML || "";
  } catch {
    return "";
  }
}
