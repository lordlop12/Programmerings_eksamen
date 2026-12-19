# Loganalyse – Cybersikkerhed 1. semester

## Formål

Applikationen er udviklet som en del af førstesemesterprojektet
på professionsbacheloruddannelsen i Cybersikkerhed ved UCL.

Formålet er at automatisere indlæsning, strukturering, lagring
og analyse af Linux-serverlogs og B2B-API-logs.

## Funktionalitet

- Automatisk identifikation af logformat.
- Parsing af Linux-serverlogs med Regex.
- Parsing af B2B-API-logs med split().
- Validering og fejlhåndtering.
- Lagring af strukturerede logdata i SQLite.
- Identifikation og optælling af sikkerhedshændelser.
- Præsentation af resultater i terminalen.

## Systemkrav

- Python 3

Applikationen anvender følgende indbyggede Python-moduler:

- re
- datetime
- sqlite3

Der kræves ingen tredjepartsbiblioteker.

## Eksekvering

1. Download eller klon repositoryet.
2. Åbn en terminal i projektmappen.
3. Eksekver følgende kommando:

```bash
python main.py
```

På Linux kan følgende kommando anvendes:

```bash
python3 main.py
```

4. Angiv stien til den ønskede logfil, eksempelvis:

```
logs/linux_server.log
```

eller:

```
logs/b2b_api.log
```

5. Vælg, om de strukturerede logregistreringer skal vises.

## Database

SQLite-databasen logs.db oprettes automatisk af applikationen.

Databasen indeholder to tabeller:

- linux_logs
- api_logs

Gentagen import af samme logfil kan medføre duplicates,
da automatisk kontrol ikke er implementeret.

## Testdata

Mappen logs indeholder de udleverede logfiler samt egne
testfiler til afprøvning af validering og fejlhåndtering.

De udleverede logfiler og deres dokumentation findes her:

https://github.com/mesn1985/cyb.1Semester.eksamen