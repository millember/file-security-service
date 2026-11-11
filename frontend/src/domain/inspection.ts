export type Profile = "photo" | "document";
export type MalwareScan = "enabled" | "disabled" | "unknown";
export interface Inspection {
  file: Blob;
  format: string;
  transformed: boolean;
  malwareScan: MalwareScan;
}
export interface InspectionRepository {
  inspect(file: File, profile: Profile, signal: AbortSignal): Promise<Inspection>;
}
export const extensions: Record<Profile, string[]> = {
  photo: ["jpg", "jpeg", "png", "webp"],
  document: ["pdf", "jpg", "jpeg", "png", "webp", "doc", "docx", "xls", "xlsx"],
};
export const maxSize: Record<Profile, number> = { photo: 15 * 1024 ** 2, document: 20 * 1024 ** 2 };
export function validateUpload(file: File, profile: Profile): string | null {
  if (!file.size) return "Файл пустой. Выбери другой файл.";
  if (file.size > maxSize[profile]) return `Максимальный размер — ${maxSize[profile] / 1024 ** 2} МБ.`;
  if (!extensions[profile].includes(file.name.split(".").pop()?.toLowerCase() ?? ""))
    return "Этот формат не подходит для выбранного режима.";
  return null;
}
