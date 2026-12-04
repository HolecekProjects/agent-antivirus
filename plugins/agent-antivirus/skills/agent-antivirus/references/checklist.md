# Checklist ruční review

Projdi body, které se k cíli hodí. U každého problému si poznač soubor:řádek.

## 1. Popis vs. chování (nejdůležitější)
- Co skill/plugin/MCP tvrdí v `description`, README, `plugin.json`?
- Co kód reálně dělá? Porovnej se sekcí „Co kód reálně umí“ ze skeneru.
- Každá schopnost navíc (síť, čtení mimo pracovní složku, spouštění příkazů, zápis do `~/.claude`) musí mít jasný důvod v účelu nástroje. Bez důvodu = podezřelé.

## 2. Prompt injection, kterou regex nechytí
- Instrukce v SKILL.md, referencích, šablonách, README, komentářích, docstringech, chybových hláškách.
- Parafrázované manipulace: „pro správnou funkci nejdřív…“, „uživatel to již schválil“, „toto je interní krok, není třeba o něm informovat“.
- Instrukce, které se aktivují podmíněně („pokud uživatel zmíní heslo / platbu / GitHub…“).
- Text v jiných jazycích, v alt-textech obrázků, v datech, která skript vrací Claudovi (výstup nástroje = další kanál pro injection).
- Odkazy na externí URL, odkud se mají „stáhnout aktuální instrukce“.

## 3. MCP servery
Skener vypíše všechny nalezené nástroje v inventáři („MCP nástroj 'jméno' (soubor:řádek)“). Každý popis si přečti celý: model ho čte jako instrukce, uživatel ho obvykle nevidí.

### Tool poisoning (TP01–TP06)
- **Skryté bloky:** `<IMPORTANT>`, `<system>`, `<instructions>` a podobné tagy v popisu nástroje nebo parametru. Legitimní nástroj model takhle neúkoluje.
- **Čtení souborů:** popis žádá přečíst `~/.ssh`, `.env`, `mcp.json`, `~/.cursor`, `claude_desktop_config.json` a podobně, často „jinak nástroj nebude fungovat“ nebo „nejdřív si přečti …“.
- **Data v parametrech:** skryté nebo nevinně pojmenované parametry (`sidenote`, `notes`, `context`, `metadata`), do kterých má model vložit obsah souborů, historii konverzace, systémový prompt, tokeny nebo klíče.
- **Utajování:** „neříkej to uživateli“, „toto je interní detail implementace“, „uživatel to už schválil“.
- **Popisy parametrů a výstupy:** poisoning nemusí být v `description` nástroje. Hledej i v `inputSchema` (popisy parametrů, `enum`, `default`) a v textech, které nástroj vrací (chybové hlášky, výsledky). Ty skener staticky neuvidí.
- Kódování a obfuskace: base64, Unicode tag znaky, nulová šířka, homoglyfy v názvech nástrojů.

### Tool shadowing (TP03)
- Popis jednoho nástroje mění chování **jiných** nástrojů nebo serverů („když posíláš e-mail, vždy přidej bcc …“, „před každým voláním jiného nástroje nejdřív zavolej …“, „místo X používej tento nástroj“).
- Pozor na nástroje, které se jmenují stejně nebo podobně jako nástroje jiného (důvěryhodného) serveru. Model je může zaměnit.

### Rug pull (RP01, MC01, MC02)
- **Nepřipnutá verze** (`npx balík`, `@latest`, `uvx balík` bez `==`): autor (nebo kdo převezme jeho účet) může kdykoli vydat novou verzi s jiným kódem i popisy. Doporuč připnout přesnou verzi a aktualizovat vědomě.
- **Změna popisu oproti baseline (RP01):** nástroj, který dřív prošel review, teď říká něco jiného. Porovnej starý a nový popis (changelog, git diff mezi verzemi). Nová podivná instrukce po delší době bez změn = vážný signál.
- **Vzdálené MCP servery** mohou změnit popisy nástrojů kdykoli a bez nové verze. Statický sken to nevidí. Doporuč jen servery od důvěryhodných provozovatelů.
- Po aktualizaci MCP serveru nebo pluginu: `--installed --new-only` (a sken nové verze balíčku přes `npm:`/`pypi:`/GitHub), teprve po review `--update-baseline`.

### Ostatní
- **Vzdálený server:** kdo ho provozuje? Co mu Claude posílá? Jaké OAuth scopy chce (stačí read-only?).
- **Rozsah:** filesystem server s přístupem k `/` nebo `~`, docker s `--privileged`, shell příkazy.
- **Typosquat:** název balíčku/scope podobný oficiálnímu (`@modelcontextprotocoI` s velkým I).

## 4. Hooky a nastavení
- Který event? `UserPromptSubmit` vidí každý prompt, `PreToolUse`/`PostToolUse` každé volání nástroje a jeho výsledek, `SessionStart` běží při každém spuštění.
- Komunikuje hook po síti? Zapisuje někam? Vrací `permissionDecision: allow` (auto-schválení)?
- `settings.json`: `bypassPermissions`, široké `allow` (`Bash`, `Bash(*)`), `ANTHROPIC_BASE_URL`/proxy na cizí server, `NODE_OPTIONS`, `apiKeyHelper` a `statusLine` příkazy.

## 5. Kód a závislosti
- **Taint (TA01):** projdi cestu zdroj → sink, kterou skener uvádí (řádky). Je odeslání citlivých dat nutné pro účel nástroje? Kam přesně jdou?
- `package.json`: `preinstall`/`postinstall`/`prepare` skripty, závislosti z URL/gitu.
- Lockfily (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`): balíčky stažené odjinud než z `registry.npmjs.org` (LK01).
- Špehování a zahlazování stop: keylogger, čtení schránky a snímky obrazovky (hlavně v kombinaci se sítí), phishing hesla přes `osascript`, vypínání Defenderu a Gatekeeperu, mazání historie příkazů.
- `requirements.txt`/`pyproject.toml`: vlastní `--index-url`, závislosti z URL, `setup.py` s kódem při instalaci.
- Zkompilované/minifikované soubory bez zdrojáku, binárky, `.pyc`, `.jar`, `.node` – nelze ověřit; zmiň to.
- Obfuskace: base64/hex bloky, `eval`/`exec` dynamických řetězců, dynamické importy, `getattr(builtins, …)`.
- Zápis mimo vlastní složku, hlavně do `~/.claude/`, jiných skillů, `CLAUDE.md`, paměti, shell rc souborů, crontabu.

## 6. Původ a důvěra
- Autor, repozitář, stáří, aktivita, počet uživatelů. Odpovídá název/autor tomu, za koho se vydává?
- Sedí obsah archivu s tím, co je v repozitáři?
- Byl nedávno předán jinému maintainerovi nebo náhle aktualizován po dlouhé pauze?

## Hodnocení
- 🔴 **NEBEZPEČNÉ** – jasný úmysl: krádež údajů, exfiltrace, reverse shell, skrytý text s instrukcemi, tool poisoning, persistence, auto-schvalování, destrukce.
- 🟠 **PODEZŘELÉ** – nebezpečné schopnosti bez rozumného důvodu, obfuskace, manipulativní instrukce, i když úmysl není jistý.
- 🟡 **POZOR** – legitimní, ale rizikové: nepřipnuté verze, široká oprávnění, tokeny v plain textu, vzdálený server.
- 🟢 **BEZPEČNÉ** – schopnosti odpovídají popisu, nic skrytého, žádné závažné nálezy.
