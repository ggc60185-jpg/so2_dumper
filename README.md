# so2_dumper

## Сборка

Необходимы JDK 11, Android SDK и NDK.

```sh
bash ./gradlew :module:assembleRelease
```

Готовый Zygisk модуль появится в `out/so2_dumper-v1.4.0-release.zip`.

## Использование

1. Установите `so2_dumper-v1.4.0-release.zip`.
2. Запустите Standoff 2.

Модуль создаст следующие файлы:

```text
/data/data/com.axlebolt.standoff2/files/global-metadata.dat
/data/data/com.axlebolt.standoff2/files/so2-dump-info.txt
/data/data/com.axlebolt.standoff2/files/dump.cs
/data/data/com.axlebolt.standoff2/files/dump-readable.cs
/data/data/com.axlebolt.standoff2/files/deobfuscation-map.csv
```

`dump.cs` сохраняет исходные имена metadata. В `dump-readable.cs` обфусцированные
типы, члены и параметры заменены согласованными псевдонимами.

`deobfuscation-map.csv` хранит соответствия, уровень уверенности
`exact/inherited/structural/guess` и структурный отпечаток. Это не
восстановленные исходные имена; отпечаток сохраняется, пока не меняется
соответствующая структура metadata.

Готовый результат используется повторно. Чтобы принудительно пересоздать его,
создайте файл `so2-force-redump` в этой же папке перед запуском игры. При ошибке
модуль запишет причину в `so2-dump-error.txt`, сохранив предыдущий проверенный
результат. Маркер удаляется только после успешного пересоздания.
