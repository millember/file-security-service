import { describe, expect, it } from "vitest";
import { HttpInspectionRepository } from "./http-inspection";
import { validateUpload } from "../domain/inspection";

const file = new File(["%PDF-1.7\n%%EOF"], "sample.pdf", { type: "application/pdf" });
describe("inspection transport", () => {
  it("sends a multipart file and preserves an explicitly disabled malware scan", async () => {
    const signal = new AbortController().signal;
    const request: typeof fetch = async (url, init) => {
      expect(url).toBe("/file-api/inspect");
      expect(init?.signal).toBe(signal);
      const form = init?.body as FormData;
      expect(form.get("profile")).toBe("document");
      expect((form.get("file") as File).name).toBe("sample.pdf");
      expect(init?.headers).toBeUndefined();
      return new Response(file, { headers: { "X-Detected-Format": "pdf", "X-Transformed": "0", "X-Malware-Scan": "disabled" } });
    };
    const result = await new HttpInspectionRepository(request).inspect(file, "document", signal);
    expect(result.malwareScan).toBe("disabled");
    expect(result.transformed).toBe(false);
    expect(result.format).toBe("pdf");
    expect(await result.file.text()).toContain("%PDF");
  });
  it("does not infer an antivirus check from a missing header", async () => {
    const request: typeof fetch = async () => new Response(file);
    expect((await new HttpInspectionRepository(request).inspect(file, "document", new AbortController().signal)).malwareScan).toBe("unknown");
  });
  it.each([413, 429, 502])("handles proxy errors without parsing an HTML page as JSON (%s)", async status => {
    const request: typeof fetch = async () => new Response("<html>error</html>", { status });
    await expect(new HttpInspectionRepository(request).inspect(file, "document", new AbortController().signal)).rejects.toThrow();
  });
  it("shows a backend rejection", async () => {
    const request: typeof fetch = async () => Response.json({ detail: "Формат не совпадает" }, { status: 400 });
    await expect(new HttpInspectionRepository(request).inspect(file, "document", new AbortController().signal)).rejects.toThrow("Формат не совпадает");
  });
});
it("validates empty files, profile extensions and profile-specific sizes", () => {
  expect(validateUpload(new File([], "photo.png"), "photo")).toContain("пустой");
  expect(validateUpload(file, "photo")).toContain("формат");
  const large = new File([new Uint8Array(16 * 1024 ** 2)], "photo.png");
  expect(validateUpload(large, "photo")).toContain("15");
  expect(validateUpload(large, "document")).toBeNull();
});
