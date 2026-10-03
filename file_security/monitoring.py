from prometheus_client import Counter, Histogram

INSPECTIONS = Counter(
    "file_security_inspections_total",
    "Количество проверок файлов",
    ("result", "profile"),
)
INSPECTIONS_SECONDS = Histogram(
    "file_security_inspection_seconds",
    "Время полной проверки файла",
)
