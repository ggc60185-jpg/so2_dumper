# so2_dumper

## Сборка

Необходимы JDK 11, Android SDK и NDK.

```sh
bash ./gradlew :module:assembleRelease
```

Готовый Zygisk модуль появится в `out/so2_dumper-v1.7.0-release.zip`.

## Запуск

1. Установите `so2_dumper-v1.7.0-release.zip`.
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
- `ai-overrides.csv` — редактируемые человеком или нейросетью подтверждённые
  псевдонимы.
- `ai-overrides-status.csv` — результат проверки каждой строки overrides.
- `ai-overrides.example.csv` — пример допустимого формата.
- `so2-dump-info.txt` — версия, хеши, размеры и статистика результата.
- `export-status.txt` — подтверждение завершённого экспорта.
- `so2-dump-error.txt` — причина ошибки, если версия игры не поддерживается или
  проверка результата не прошла.

`dump-readable.cs` и `deobfuscation-map.csv` содержат не восстановленные исходные
имена разработчиков, а детерминированные псевдонимы. Для каждого из них сохранены
уверенность и признаки, на которых основан выбор.

## Работа с нейросетью

Передайте нейросети `ai-context.jsonl` и нужные фрагменты `dump-readable.cs`.
Подтверждённые переименования она может записать в `ai-overrides.csv`:

```csv
kind,structural_fingerprint,alias,reason
type,so2:0123456789abcdef01234567,PlayerInventory,confirmed from fields and call graph
```

Допустимые значения `kind`: `type`, `field`, `property`, `event`, `method`.
Отпечаток нужно копировать из `ai-context.jsonl` или `deobfuscation-map.csv`.
После изменения файла снова запустите игру: модуль проверит все строки, применит
только однозначные безопасные псевдонимы и обновит `ai-overrides-status.csv`.

Модуль принимает только точный профиль поддерживаемой версии `libunity.so`.
Неполный или непроверенный результат не публикуется поверх предыдущего дампа.
