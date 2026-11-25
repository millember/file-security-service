import { version } from "../../package.json";
import { useEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowUpRight, Check, Download, FileCheck2, FileUp, LoaderCircle, ShieldCheck } from "lucide-react";
import { extensions, maxSize, validateUpload } from "../domain/inspection";
import type { Inspection, InspectionRepository, Profile } from "../domain/inspection";

export function Inspector({ repository }: { repository: InspectionRepository }) {
  const [profile, setProfile] = useState<Profile>("document");
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<Inspection | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [url, setUrl] = useState("");
  const controller = useRef<AbortController | null>(null);
  const input = useRef<HTMLInputElement | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  useEffect(() => {
    if (!result) return;
    const objectUrl = URL.createObjectURL(result.file);
    setUrl(objectUrl);
    return () => URL.revokeObjectURL(objectUrl);
  }, [result]);
  function selectFile(next: File | null) {
    setFile(next); setResult(null); setError(next ? validateUpload(next, profile) ?? "" : "");
  }
  async function inspect() {
    if (!file || busy) return;
    const invalid = validateUpload(file, profile);
    if (invalid) { setError(invalid); return; }
    const request = new AbortController();
    controller.current = request;
    setBusy(true); setError(""); setResult(null);
    const timeout = window.setTimeout(() => request.abort(), 60_000);
    try { setResult(await repository.inspect(file, profile, request.signal)); }
    catch (cause) {
      setError(request.signal.aborted ? "Проверка прервана. Попробуй ещё раз." : cause instanceof Error ? cause.message : "Не удалось выполнить проверку.");
    } finally { window.clearTimeout(timeout); setBusy(false); }
  }
  return <>
    <a className="skip-link" href="#main">К проверке</a>
    <header><a className="brand" href="https://oppennec.ru">oppennec <span>/ LAB</span></a><a className="nav" href="https://pet.oppennec.ru">Пет-проекты <ArrowUpRight size={16}/></a></header>
    <main id="main">
      <a className="back" href="https://pet.oppennec.ru"><ArrowLeft size={16}/> Все проекты</a>
      <div className="intro"><div><span className="eyebrow">FILE SECURITY / v{version}</span><h1>Что внутри<br/>твоего <em>файла?</em></h1><p className="lead">Расширение — только имя.<br/>Проверим реальный формат и структуру.</p></div><div className="hero-mark" aria-hidden="true"><ShieldCheck size={112} strokeWidth={1}/><span>LOOK INSIDE ↗</span></div></div>
      <div className="workspace">
        <section className="panel" aria-labelledby="upload-title">
          <div className="panel-heading"><h2 id="upload-title">Проверка файла</h2><span>01 / UPLOAD</span></div>
          <fieldset disabled={busy}><legend>Тип файла</legend><div className="profiles">{(["document", "photo"] as const).map(p => <label key={p} className={profile === p ? "selected" : ""}><input type="radio" name="profile" value={p} checked={profile === p} onChange={() => { setProfile(p); setFile(null); setResult(null); setError(""); if (input.current) input.current.value = ""; }}/>{p === "document" ? "Документ" : "Фотография"}</label>)}</div></fieldset>
          <label className={`drop-zone ${busy ? "disabled" : ""}`} onDragOver={e => e.preventDefault()} onDrop={e => { e.preventDefault(); if (!busy) selectFile(e.dataTransfer.files[0] ?? null); }}>
            <FileUp size={34} strokeWidth={1.3}/><strong>{file ? file.name : "Перетащи файл сюда"}</strong><span>или нажми, чтобы выбрать</span><small>До {maxSize[profile] / 1024 ** 2} МБ · {extensions[profile].join(", ").toUpperCase()}</small>
            <input ref={input} aria-label="Выбрать файл" type="file" disabled={busy} accept={extensions[profile].map(ext => `.${ext}`).join(",")} onChange={e => selectFile(e.target.files?.[0] ?? null)}/>
          </label>
          {file && <p className="file-size">{(file.size / 1024).toLocaleString("ru", { maximumFractionDigits: 1 })} КБ</p>}
          <button className="primary" disabled={busy || !file || !!validateUpload(file, profile)} onClick={inspect}>{busy ? <><LoaderCircle className="spinner" size={18}/> Проверяем…</> : <>Проверить файл <ArrowUpRight size={18}/></>}</button>
          {busy && <button className="cancel" onClick={() => controller.current?.abort()}>Отменить</button>}
          <p className="privacy">Файл обрабатывается на сервере. Временная копия удаляется после завершения запроса; в журнале остаётся результат и хеш.</p>
          {error && <p role="alert" className="error">{error}</p>}
        </section>
        <section className="panel result-panel" aria-labelledby="result-title" aria-live="polite" aria-busy={busy}>
          <div className="panel-heading"><h2 id="result-title">Результат</h2><span>02 / INSPECT</span></div>
          {result ? <div className="result"><div className="success-icon"><Check size={28}/></div><h3>Формат прошёл проверку</h3><p>Это результат проверки формата и структуры, а не гарантия безопасности файла.</p><dl><dt>Реальный формат</dt><dd>{result.format.toUpperCase()}</dd><dt>Нормализация</dt><dd>{result.transformed ? "Выполнена" : "Не требуется"}</dd><dt>Антивирус</dt><dd>{result.malwareScan === "enabled" ? "Проверка выполнена" : result.malwareScan === "disabled" ? "Не выполнялась" : "Статус неизвестен"}</dd></dl>{url && <a className="download" href={url} download={file?.name ?? "checked-file"}><Download size={18}/> Скачать обработанный файл</a>}</div> : <div className="empty"><FileCheck2 size={60} strokeWidth={1}/><h3>{busy ? "Изучаем содержимое" : "Здесь появится результат"}</h3><p>{busy ? "Определяем формат, проверяем структуру и обрабатываем изображение." : "Выбери документ или фотографию и запусти проверку."}</p></div>}
        </section>
      </div>
      <aside className="notice"><ShieldCheck size={22}/><p><strong>Проверка формата ≠ антивирус.</strong> На публичном сервере ClamAV отключён. Здесь доступны определение формата, проверка структуры и нормализация изображений. DOC и XLS проходят только проверку сигнатуры; не все активные элементы документов обнаруживаются.</p></aside>
      <section className="steps"><div><span>01</span><h3>Реальный формат</h3><p>Сопоставляем расширение с содержимым, не доверяя типу от браузера.</p></div><div><span>02</span><h3>Структура</h3><p>Проверяем базовую структуру PDF и контейнеров DOCX / XLSX.</p></div><div><span>03</span><h3>Изображения</h3><p>Декодируем и пересохраняем фотографии в исходном формате.</p></div></section>
    </main><footer><a className="brand" href="https://oppennec.ru">oppennec</a><span>Небольшой проект. Внимание к деталям.</span></footer>
  </>;
}
