# so2_dumper

## Сборка

Необходимы JDK 11, Android SDK и NDK.

```sh
bash ./gradlew :module:assembleRelease
```

Готовый Zygisk модуль появится в `out/so2_dumper-v1.8.0-release.zip`.

## Запуск

1. Установите `so2_dumper-v1.8.0-release.zip`.
2. Запустите Standoff 2.

Проверенные результаты появятся в `Download/so2dumper` во внутренней памяти:

```text
/storage/emulated/0/Download/so2dumper/
```

## Файлы

- `global-metadata.dat` — восстановленная Unity metadata v39.
- `dump.cs` — канонический дамп с исходными именами metadata.
- `dump-readable.cs` — дамп с согласованными псевдонимами вместо обфусцированных
  имён.
- `deobfuscation-map.csv` — псевдонимы, оценка уверенности, доказательства и
  устойчивые структурные отпечатки.
- `semantic-xrefs.csv` — вызовы, строки, обращения к полям, state-machine,
  лямбды и межпроцедурные связи.
- `event-di-graph.csv` — подписки на события и сигналы, регистрация, разрешение и
  внедрение зависимостей.
- `version-diff.csv` — перенос проверенных псевдонимов между дампами по точному и
  уникальному нечёткому совпадению.
- `native-symbols.csv`, `ida-import.py`, `ghidra-import.py` — имена методов по RVA
  и импорт в IDA или Ghidra.
- `ai-context.jsonl` — нормализованный контекст типов, полей, свойств, событий и
  методов для анализа нейросетью.
- `ai-context-index.csv` — проверяемый байтовый индекс всех записей контекста.
- `so2-query.py` — быстрый локальный поиск и сборка компактного контекста через
  кэш SQLite.
- `so2ctl.py` — безопасные команды для ADB, повторного дампа и overrides.
- `ai-overrides.csv` — редактируемые человеком или нейросетью подтверждённые
  псевдонимы.
- `ai-overrides-status.csv` — результат проверки каждой строки overrides.
- `ai-overrides.example.csv` — пример допустимого формата.
- `so2-dump-info.txt` — версия, хеши, размеры и статистика результата.
- `export-status.txt` — подтверждение завершённого экспорта.
- `so2-dump-error.txt` — причина ошибки, если версия игры не поддерживается или
  проверка результата не прошла.
- `unsupported-build.json` — версия приложения, build-id, ELF-сегменты и
  кандидаты адресов регистраций для добавления поддержки новой версии игры.

`dump-readable.cs` и `deobfuscation-map.csv` содержат не восстановленные исходные
имена разработчиков, а детерминированные псевдонимы. Для каждого из них сохранены
уверенность и признаки, на которых основан выбор.

## Работа на компьютере

Скопировать все результаты с телефона в `~/Downloads/so2dumper`:

```sh
python3 tools/so2ctl.py pull
```

Найти символ по имени, RVA, отпечатку или паре `kind:index`:

```sh
python3 ~/Downloads/so2dumper/so2ctl.py find PlayerInventory
```

Собрать связанный компактный пакет для нейросети вместо передачи всего дампа:

```sh
python3 ~/Downloads/so2dumper/so2ctl.py context PlayerInventory
```

Команда создаст `ai-prompt.json`. Кэш `so2-index.sqlite` перестраивается
автоматически при изменении `ai-context.jsonl`.

## Работа с нейросетью

Передайте нейросети `ai-prompt.json` и при необходимости нужные фрагменты
`dump-readable.cs`.
Подтверждённые переименования она может записать в `ai-overrides.csv`:

```csv
kind,structural_fingerprint,alias,reason
type,so2:0123456789abcdef01234567,PlayerInventory,confirmed from fields and call graph
```

Допустимые значения `kind`: `type`, `field`, `property`, `event`, `method`.
Отпечаток нужно копировать из `ai-context.jsonl` или `deobfuscation-map.csv`.
После изменения файла примените его атомарно и дождитесь нового экспорта:

```sh
python3 ~/Downloads/so2dumper/so2ctl.py apply-overrides \
  ~/Downloads/so2dumper/ai-overrides.csv
```

Модуль проверит все строки, применит только однозначные безопасные псевдонимы и
обновит `ai-overrides-status.csv`. Принудительно пересобрать дамп или посмотреть
состояние можно командами:

```sh
python3 ~/Downloads/so2dumper/so2ctl.py redump --force
python3 ~/Downloads/so2dumper/so2ctl.py status
```

Модуль принимает только точный профиль поддерживаемой версии `libunity.so`.
Неполный или непроверенный результат не публикуется поверх предыдущего дампа.
