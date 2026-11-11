import type { Inspection, InspectionRepository, Profile } from "../domain/inspection";

export class HttpInspectionRepository implements InspectionRepository {
  constructor(private readonly request: typeof fetch = (...args) => fetch(...args)) {}
  async inspect(file: File, profile: Profile, signal: AbortSignal): Promise<Inspection> {
    const data = new FormData();
    data.set("file", file);
    data.set("profile", profile);
    const response = await this.request("/file-api/inspect", { method: "POST", body: data, signal });
    if (!response.ok) {
      let message = response.status === 413 ? "Файл слишком большой." :
        response.status === 429 ? "Слишком много запросов. Попробуй чуть позже." :
        response.status >= 500 ? "Сервис временно недоступен. Попробуй позже." : "Файл не прошёл проверку.";
      if (response.headers.get("content-type")?.includes("application/json")) {
        const error: unknown = await response.json();
        if (response.status < 500 && typeof error === "object" && error !== null && "detail" in error && typeof error.detail === "string") message = error.detail;
      }
      throw new Error(message);
    }
    const scan = response.headers.get("X-Malware-Scan");
    return {
      file: await response.blob(),
      format: response.headers.get("X-Detected-Format") ?? "неизвестен",
      transformed: response.headers.get("X-Transformed") === "1",
      malwareScan: scan === "enabled" || scan === "disabled" ? scan : "unknown",
    };
  }
}
