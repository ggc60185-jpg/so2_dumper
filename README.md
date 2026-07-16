# so2_dumper

## Сборка

Необходимы JDK 11, Android SDK и NDK.

```sh
bash ./gradlew :module:assembleRelease
```

Готовый Zygisk модуль появится в `out/so2_dumper-v1.6.0-release.zip`.

## Использование

1. Установите `so2_dumper-v1.6.0-release.zip`.
2. Запустите Standoff 2.

Модуль создаст следующие файлы:

```text
/data/data/com.axlebolt.standoff2/files/global-metadata.dat
/data/data/com.axlebolt.standoff2/files/so2-dump-info.txt
/data/data/com.axlebolt.standoff2/files/dump.cs
/data/data/com.axlebolt.standoff2/files/dump-readable.cs
/data/data/com.axlebolt.standoff2/files/deobfuscation-map.csv
/data/data/com.axlebolt.standoff2/files/semantic-xrefs.csv
/data/data/com.axlebolt.standoff2/files/version-diff.csv
/data/data/com.axlebolt.standoff2/files/event-di-graph.csv
/data/data/com.axlebolt.standoff2/files/native-symbols.csv
/data/data/com.axlebolt.standoff2/files/ida-import.py
/data/data/com.axlebolt.standoff2/files/ghidra-import.py
```

`dump.cs` сохраняет исходные имена metadata. В `dump-readable.cs` обфусцированные
типы, члены и параметры заменены согласованными псевдонимами.

`deobfuscation-map.csv` хранит соответствия, уверенность от 0 до 100, список
подтверждающих признаков и отпечатки структуры и окружения. Это не
восстановленные исходные имена, а согласованные псевдонимы с указанием причины,
по которой они выбраны.

`semantic-xrefs.csv` связывает методы с прямыми и виртуальными вызовами, строками,
чтением и записью полей, state-machine, лямбдами и именами сериализации. Для
коротких обёрток добавляется ограниченный межпроцедурный анализ.

`event-di-graph.csv` содержит связи подписки и отписки от событий и сигналов, а
также найденные операции регистрации, разрешения и внедрения зависимостей.

`version-diff.csv` сравнивает результат с предыдущим `deobfuscation-map.csv`.
Псевдонимы переносятся сначала по точному отпечатку, затем по совпадению формы и
окружения; для нечёткого совпадения сохраняются режим и оценка сходства.

`native-symbols.csv` содержит уникальные имена для RVA методов. Запустите
`ida-import.py` в IDA или `ghidra-import.py` в Ghidra и выберите этот CSV, чтобы
добавить имена в открытую `libunity.so`.

Параметры конкретной версии игры, смещения и ожидаемые хеши собраны в профиле.
Модуль создаёт результат только после точного совпадения профиля `libunity.so`.

Готовый результат используется повторно. Чтобы принудительно пересоздать его,
создайте файл `so2-force-redump` в этой же папке перед запуском игры. При ошибке
модуль запишет причину в `so2-dump-error.txt`, сохранив предыдущий проверенный
результат. Маркер удаляется только после успешного пересоздания.
