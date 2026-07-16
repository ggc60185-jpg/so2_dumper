# so2_dumper

## Сборка

Необходимы JDK 11, Android SDK и NDK.

```sh
bash ./gradlew :module:assembleRelease
```

Готовый Zygisk модуль появится в `out/so2_dumper-v1.2.0-release.zip`.

## Использование

1. Установите `so2_dumper-v1.2.0-release.zip`.
2. Запустите Standoff 2.

Модуль создаст следующие файлы:

```text
/data/data/com.axlebolt.standoff2/files/global-metadata.dat
/data/data/com.axlebolt.standoff2/files/so2-dump-info.txt
/data/data/com.axlebolt.standoff2/files/dump.cs
```
