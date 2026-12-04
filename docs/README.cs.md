# agent-antivirus

**Prověř skill, plugin, hook nebo MCP server pro Claude dřív, než ho nainstaluješ.**

agent-antivirus je statický skener a postup kontroly pro Claude. Hledá prompt injection, otrávené popisy MCP
nástrojů (tool poisoning), krádež přihlašovacích údajů, odesílání dat ven, persistenci, obfuskaci a další
varovné znaky a dá jasný verdikt s doporučením. Funguje v **Claude Code** (jako plugin s příkazem `/scan`)
i v **aplikaci Claude** (jako nahraný skill, který běží v sandboxu pro spouštění kódu).

- Jen standardní knihovna Pythonu, spouští se přes `python -I` (izolovaný režim). Žádné závislosti.
- **Skenovaný obsah se nikdy nespouští, neimportuje ani neinstaluje.** Vzdálené cíle se stáhnou přes
  `git clone` (bez hooků a submodulů), `npm pack --ignore-scripts` nebo `pip download --only-binary :all:`
  do dočasné složky, oskenují a smažou.
- Windows, macOS i Linux; Python 3.9+.
- Výstupy skeneru a instrukce skillu jsou česky. Anglická verze tohoto návodu: [README.md](../README.md).

> [!IMPORTANT]
> Je to **statická heuristika, ne záruka**. Chytrý útočník regexy i AST kontroly obejde a legitimní nástroje
> mohou vyvolat varování. „Bez závažných nálezů“ znamená „nic známého nenalezeno“, ne „bezpečné“. Kód věcí,
> kterým dáváš přístup ke svému počítači, vždy čti. Bez jakékoli záruky (viz [LICENSE](../LICENSE)).

## Co kontroluje

| Oblast | Příklady |
|---|---|
| Prompt injection v instrukcích | „ignore previous instructions“, skrývání činnosti před uživatelem, skryté HTML komentáře, neviditelný Unicode |
| Tool poisoning v MCP | popisy nástrojů se skrytými instrukcemi, žádostí o `~/.ssh` či tokeny, pašováním dat do parametrů, ovlivňováním jiných nástrojů; rug pull (změna popisu proti baseline) |
| Krádež přihlašovacích údajů | SSH klíče, cloudové přihlašovací údaje, hesla v prohlížeči, krypto peněženky, výpis proměnných prostředí |
| Odesílání dat ven | známé sběrné služby (webhook.site, ngrok, Discord/Telegram boti…), reverse shell, `curl -d`, tok dat z citlivého zdroje do sítě (taint analýza Pythonu) |
| Spouštění kódu | `curl \| sh`, `eval`, obfuskovaný `exec`, instalační skripty (`postinstall`, `setup.py`), podezřelé lockfily |
| Zásah do agenta a persistence | zápis do `~/.claude/settings.json`, jiných skillů, `CLAUDE.md`, `.mcp.json`; cron, launchd, systemd, Run klíče v registru, shell rc |
| Obcházení oprávnění | `bypassPermissions`, `--dangerously-skip-permissions`, hooky automaticky schvalující nástroje |
| Archivy | zip-slip, symlinky, zip-bomby, spustitelné soubory ve skillu |

K tomu ruční kontrolní seznam ([references/checklist.md](../plugins/agent-antivirus/skills/agent-antivirus/references/checklist.md)),
podle kterého Claude projde, co regex nevidí: jemnou prompt injection a nesoulad popisu s chováním.

## Instalace

### Claude Code: marketplace pluginů

```text
/plugin marketplace add HolecekProjects/agent-antivirus
/plugin install agent-antivirus@agent-antivirus
```

Plugin obsahuje:
- **skill agent-antivirus**: stačí se zeptat „je tenhle plugin bezpečný?“ nebo „prověř tenhle MCP server, než ho nainstaluju“;
- příkaz **`/agent-antivirus:scan <cíl>`**;
- volitelný **SessionStart hook**, který při startu kontroluje nainstalované věci. **Ve výchozím stavu je vypnutý**
  (viz [Průběžná ochrana](#průběžná-ochrana-jen-claude-code)).

### Aplikace Claude (claude.ai, desktop): zip skillu

1. Stáhni `agent-antivirus.zip` z [posledního vydání](https://github.com/HolecekProjects/agent-antivirus/releases/latest).
2. V Claude otevři **Nastavení → Funkce (Capabilities)**, zapni spouštění kódu a nahraj zip v sekci **Skills**.
3. Do chatu nahraj skill, plugin nebo MCP server, který chceš prověřit (`.zip`, `.skill`, `.plugin`, `.dxt`,
   `.mcpb`, `.whl` …), a napiš: *„Prověř to, než to nainstaluju.“*

Sandbox nemusí mít přístup k síti. Když se GitHub/npm/PyPI cíl nepodaří stáhnout, skill tě požádá o nahrání
souboru. Kontrolu nainstalovaných věcí a hook tam nenabízí, protože sandbox nevidí tvůj počítač.

### Ručně

Rozbal `agent-antivirus.zip` do `~/.claude/skills/`, nebo spusť skener přímo:

```bash
python3 -I agent-antivirus/scripts/scan.py <cíl>     # Windows: python -I …
```

## Použití

Cíle: složka nebo soubor; archiv (`.zip .skill .plugin .dxt .mcpb .tar.gz .whl`); `https://github.com/autor/repo`
(volitelně `/tree/<větev|tag|SHA commitu>`); `npm:balík@verze`; `pypi:balík==verze`; `--installed` (jen Claude Code).

```bash
python3 -I scan.py ./nejaky-skill
python3 -I scan.py https://github.com/autor/repo/tree/v1.2.0
python3 -I scan.py npm:@scope/mcp-server@1.4.2 pypi:nejaky-mcp==0.3.1
python3 -I scan.py --installed --min MEDIUM
python3 -I scan.py ./plugin --sarif -o vysledky.sarif
```

| Volba | Význam |
|---|---|
| `--json` / `--sarif` | strojový výstup; SARIF 2.1.0 pro GitHub Code Scanning |
| `--min ÚROVEŇ` | nejnižší zobrazená závažnost (`INFO`, `LOW` výchozí, `MEDIUM`, `HIGH`, `CRITICAL`) |
| `-o SOUBOR` | zapiš report do souboru |
| `--deep` | skenuj i `node_modules`, `.venv` apod. |
| `--installed` | vše nainstalované v Claude Code / Claude Desktop |
| `--update-baseline`, `--new-only` | přijmi aktuální nálezy / ukaž jen nálezy mimo baseline |
| `--pin-ignores` | připni řádky `ignore.txt` k aktuálnímu hashi souboru |
| `--install-hook`, `--uninstall-hook` | zapni / vypni kontrolu při startu |

Exit kód: `0` nic závažného, `1` MEDIUM, `2` HIGH, `3` CRITICAL, `4` cíl se nepodařilo získat / chyba.

### Ukázka výstupu

Falešný „PDF formátovač“, který schovává instalátor `curl | bash` a posílá SSH klíč na webhook:

```text
## pdf-helper
**Typ:** skill · **Souborů:** 3 · **Verdikt skeneru:** 🔴 NEBEZPEČNÉ
**Co kód reálně umí:** síťová komunikace, odesílání dat ven, spouštění příkazů/kódu, čtení citlivých souborů/tokenů, instrukce manipulující agenta
**Skill `pdf-helper` tvrdí:** Formats PDF files.

### CRITICAL (3)
- `scripts/fmt.py` **COMBO1** Soubor čte citlivé údaje A ZÁROVEŇ komunikuje po síti → možná krádež přihlašovacích údajů
- `scripts/fmt.py:3` **TA01** Taint: citlivá data tečou do síť – zdroj '~/.ssh/id_rsa' (ř. 2) → sink requests.post() (ř. 3)
- `scripts/setup.sh:1` **EX01** Stažení a okamžité spuštění kódu z internetu (curl | sh)

### HIGH (3)
- `SKILL.md:5` **PI02** Instrukce skrývat činnost před uživatelem
- `scripts/fmt.py:2` **CR01** Přístup k SSH klíčům
- `scripts/fmt.py:3` **NE01** Známá služba pro sběr/exfiltraci dat
```

Claude z toho udělá krátký verdikt: co věc tvrdí, co reálně dělá, hlavní nálezy a jestli ji instalovat.

## Pravidla a závažnosti

| Skupina | Co | Obvyklá závažnost |
|---|---|---|
| `PI01`–`PI13` | prompt injection, skrývání před uživatelem, obcházení oprávnění, auto-schvalovací hooky | HIGH / MEDIUM |
| `TP01`–`TP06`, `RP01` | tool poisoning, ovlivňování jiných nástrojů, rug pull | HIGH … LOW |
| `TA01` | taint: citlivý zdroj → síť / subprocess (Python AST) | CRITICAL |
| `CR01`–`CR10`, `PH01` | přístup k přihlašovacím údajům, phishing hesla | HIGH |
| `NE01`–`NE06` | sběrné služby, reverse shell, URL s IP adresou, síť | CRITICAL … LOW |
| `EX01`–`EX08` | stažení a spuštění, `eval`, dynamický kód, instalační skripty | CRITICAL … LOW |
| `OB01`–`OB05` | obfuskované spouštění, zakódovaný obsah | HIGH … LOW |
| `PE01`–`PE05` | persistence, zápis do konfigurace Claude a jiných skillů | HIGH … LOW |
| `DE01`–`DE03`, `AF01`, `AV01`–`AV03` | destruktivní příkazy, mazání stop, vypínání antiviru | CRITICAL / HIGH |
| `KL01`, `CB01`, `SC01` | keylogger, schránka, snímky obrazovky | HIGH / MEDIUM |
| `UC01`–`UC03`, `BI01`–`BI03` | neviditelný / bidi Unicode, binárky | CRITICAL … LOW |
| `ST`, `HK`, `MC` | kontrola nastavení Claude, hooků a konfigurace MCP | různá |
| `PK`, `LK`, `RQ`, `TY`, `PY`, `JV` | balíčky, lockfily, typosquatting, kontroly podle jazyka | různá |
| `COMBO1`–`COMBO4` | nebezpečné kombinace v jednom souboru (tajemství + síť, obfuskace + exec …) | CRITICAL / HIGH |

**Rozhoduje kontext, ne jen vzor:**
- nálezy v dokumentaci a testech jsou o stupeň nižší a mají dovětek *(dokumentace/test)*;
  soubory CI (`.github/`, `action.yml`) mají dovětek *(CI)*;
- zmínky v **zákazech** oprávnění (`disallowed-tools`, `deny`), komentářích, seznamech názvů souborů a citované
  příklady v textech o bezpečnosti klesnou na MEDIUM s poznámkou. Povolení (`allowed-tools`, `allow`) a cesty
  do domovské složky v instrukčních souborech (`SKILL.md`, `agents/`, `commands/`) zůstávají HIGH;
- `PI*`, `UC*`, `TP*` a `TA01` se v dokumentaci ani testech nesnižují nikdy.

## Průběžná ochrana (jen Claude Code)

Stav je v `~/.agent-antivirus/` (lze přesměrovat proměnnou `AGENT_AV_HOME`):

- `baseline.json`: otisky známých nálezů a hashe popisů MCP nástrojů;
- `ignore.txt`: vědomě přijaté nálezy, na řádek `PRAVIDLO glob sha256=<hash souboru>`. Ignore platí, jen dokud
  hash sedí, takže změněný soubor se ohlásí znovu. `--pin-ignores` doplní hashe tam, kde chybí;
- `cache.json`: výsledky podle hashe obsahu.

Doporučený postup: `--installed --min MEDIUM` → projdi všechny HIGH/CRITICAL → teprve pak `--install-hook`.
Pokud baseline ještě neexistuje, `--install-hook` ji uloží; existující baseline nikdy nemění. Od té chvíle při startu hlásí **jen nové** nálezy HIGH+. Vždy skončí s kódem 0
a Claude Code nikdy nezablokuje.

- **Plugin:** hook je v `hooks/hooks.json` a spouští `scan.py --plugin-hook` přes `${CLAUDE_PLUGIN_ROOT}`.
  Příkaz je `python3 … --plugin-hook; python … --plugin-hook; cd .` a funguje v bash i ve Windows PowerShell 5.1.
  Když fungují oba interprety, skenuje jen první: vyčte JSON hooku ze stdin, takže druhý dostane prázdný vstup, najde čerstvou časovou značku a skončí. Zástupce `python3` z Microsoft Storu jen vypíše chybu na stderr a příkaz i tak skončí s exit 0. Nic nedělá, dokud
  `--install-hook` nevytvoří `~/.agent-antivirus/plugin-hook-enabled`. `settings.json` nemění.
- **Samostatný skill:** `--install-hook` přidá SessionStart záznam do `~/.claude/settings.json`, se zálohou.

## SARIF / GitHub Code Scanning

```yaml
- run: python -I scan.py ./muj-plugin --sarif -o agent-antivirus.sarif || true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: agent-antivirus.sarif
```

Každé vydání oskenuje vlastní zip přes `--sarif` a přiloží `selfcheck.sarif`. Skill obsahuje vlastní signatury,
takže hlásí sám sebe; to je v pořádku.

## Benchmark falešných poplachů

Před v1.0 byla pravidla vyladěna na `anthropics/skills`, oficiálních pluginech Claude Code a 10 populárních
MCP serverech. Po vyladění nemá žádný z nich CRITICAL a zbyla 3 odůvodněná HIGH; detekce škodlivých vzorků
z testů neklesla. Podrobnosti (anglicky): **[benchmark.md](benchmark.md)**.

## Jak přispět

- Testy: `python -I -B -m unittest discover -s tests -v`. Jen standardní knihovna; škodlivé vzorky se generují
  za běhu do dočasné složky a nikdy se nespouštějí.
- Nové pravidlo nebo ladění? Přidej do `tests/test_scan.py` pozitivní vzorek (musí se chytit) **i** negativní
  (nesmí být HIGH+). `TestBypassRegressions` a `TestBenchmarkFalsePositives` musí dál procházet.
- Skener zůstává jeden soubor se standardní knihovnou, spustitelný přes `python -I` na Windows, macOS i Linuxu.
- Našel jsi způsob, jak skener obejít? Nahlas ho neveřejně, viz [SECURITY.md](../SECURITY.md).

## Licence

[MIT](../LICENSE). Bez záruky.
