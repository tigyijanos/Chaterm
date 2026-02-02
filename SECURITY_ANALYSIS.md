# Chaterm Biztonsági Elemzés

Ez a dokumentum a Chaterm alkalmazás átfogó biztonsági elemzését tartalmazza, azonosítva a potenciális biztonsági kockázatokat, anti-patterneket és ajánlásokat a javításhoz.

---

## Tartalomjegyzék

1. [Összefoglaló](#összefoglaló)
2. [Kritikus Biztonsági Problémák](#kritikus-biztonsági-problémák)
3. [Electron Biztonsági Elemzés](#electron-biztonsági-elemzés)
4. [IPC és Preload Biztonsági Elemzés](#ipc-és-preload-biztonsági-elemzés)
5. [Titkosítás és Kulcskezelés](#titkosítás-és-kulcskezelés)
6. [SSH és Hálózati Biztonság](#ssh-és-hálózati-biztonság)
7. [Adatbázis és Adattárolás](#adatbázis-és-adattárolás)
8. [Kód Injection és XSS](#kód-injection-és-xss)
9. [Parancs Végrehajtás](#parancs-végrehajtás)
10. [Naplózás és Érzékeny Adatok](#naplózás-és-érzékeny-adatok)
11. [Anti-Patternek és Problémás Minták](#anti-patternek-és-problémás-minták)
12. [Ajánlások](#ajánlások)

---

## Összefoglaló

A Chaterm egy Electron-alapú AI-vezérelt terminál eszköz, amely SSH kapcsolatokat, AI integrációt és fájlkezelést biztosít. A biztonsági elemzés során több kritikus és közepes súlyosságú problémát azonosítottunk.

### Biztonsági Értékelés Áttekintése

| Kategória | Súlyosság | Állapot |
|-----------|-----------|---------|
| **Jelszavak plaintext tárolása** | **KRITIKUS** | Problémás |
| webSecurity kikapcsolva | **KRITIKUS** | Problémás |
| sandbox kikapcsolva | **KRITIKUS** | Problémás |
| **Export plaintext jelszavakkal** | **MAGAS** | Problémás |
| v-html használat DOMPurify nélkül | **MAGAS** | Részben kezelt |
| Érzékeny adatok naplózása | **KÖZEPES** | Problémás |
| Command injection kockázatok | **KÖZEPES** | Részben kezelt |
| Titkosítási kulcskezelés | **KÖZEPES** | Részben implementált |

---

## Kritikus Biztonsági Problémák

### KRITIKUS-001: Jelszavak Plaintext Tárolása az Adatbázisban

**Fájlok:**
- `src/main/storage/db/chaterm/assets.mutations.ts`
- `src/renderer/src/assets/db/db_chaterm.js`

**Probléma:** Az SSH jelszavak és egyéb érzékeny adatok (például SSH privát kulcsok passphrase-ei) **titkosítatlanul, plaintext formában** vannak tárolva a helyi SQLite adatbázisban.

**Adatbázis séma (plaintext mezők):**

```sql
CREATE TABLE IF NOT EXISTS t_assets (
  -- ...
  password TEXT,                    -- <-- PLAINTEXT JELSZÓ
  -- ...
);

CREATE TABLE IF NOT EXISTS t_asset_chains (
  -- ...
  chain_private_key TEXT,           -- <-- PLAINTEXT PRIVÁT KULCS
  passphrase TEXT,                  -- <-- PLAINTEXT PASSPHRASE
  -- ...
);
```

**Kód példa a plaintext tárolásra:**

```typescript
// src/main/storage/db/chaterm/assets.mutations.ts:174-182
const result = insertStmt.run(
  form.label || form.ip,
  form.ip,
  uuid,
  form.auth_type,
  form.port,
  form.username,
  form.password,        // <-- PLAINTEXT, nincs titkosítva
  form.keyChain,
  // ...
)
```

**Jelenlegi Titkosítás Hiányossága:**

A titkosítás **CSAK** a felhő szinkronizáláskor történik meg (`data_cipher_text` mező), a helyi adatbázisban a jelszavak továbbra is plaintext-ként maradnak:

```typescript
// src/main/storage/data_sync/core/SyncEngine.ts:468-477
if (tableName === 't_assets_sync') {
  const sensitive: any = {}
  if (record.password !== undefined) sensitive.password = record.password
  // ... titkosítás CSAK a felhő feltöltéskor
  const combined = await encryptPayload(sensitive, service)
  return { ...rest, data_cipher_text: combined }
}
```

**Kockázatok:**
- A helyi adatbázis fájl (`chaterm_data.db`) könnyen olvasható bármilyen SQLite eszközzel
- Ha a felhasználó számítógépét megszerzi valaki, az összes jelszó azonnal látható
- Az adatbázis fájl nem titkosított, nincs jelszóval védve
- Backup/másolás esetén a jelszavak nyíltan átvihetők

**Érintett Adatok:**
| Tábla | Mező | Típus |
|-------|------|-------|
| `t_assets` | `password` | SSH jelszó |
| `t_asset_chains` | `chain_private_key` | SSH privát kulcs |
| `t_asset_chains` | `passphrase` | Privát kulcs jelszava |

---

### KRITIKUS-002: Export Plaintext Jelszavakkal

**Fájl:** `src/renderer/src/views/components/LeftTab/config/assetConfig.vue:465-517`

**Probléma:** Az asset export funkció a jelszavakat **plaintext formában** exportálja JSON fájlba.

```typescript
// src/renderer/src/views/components/LeftTab/config/assetConfig.vue:475-487
allAssets.push({
  username: node.username,
  password: node.password || '',      // <-- PLAINTEXT EXPORT
  ip: node.ip,
  label: node.label || node.title,
  group_name: node.group_name,
  auth_type: node.auth_type || 'password',
  keyChain: node.key_chain_id,
  port: node.port || 22,
  asset_type: node.asset_type || 'person',
  needProxy: node.needProxy || false,
  proxyName: node.proxyName || ''
})
```

**Exportált fájl példa (plaintext jelszóval):**

```json
[
  {
    "username": "admin",
    "password": "titkos_jelszo_123",    // <-- LÁTHATÓ JELSZÓ!
    "ip": "192.168.1.100",
    "label": "Production Server",
    "auth_type": "password",
    "port": 22
  }
]
```

**Kockázatok:**
- Az exportált JSON fájl bárki számára olvasható
- Email-ben, chat-ben küldött export fájlok jelszó kiszivárgást okozhatnak
- Backup-ban tárolt export fájlok biztonsági kockázatot jelentenek
- Verziókezelőbe véletlenül feltöltött export fájlok publikusan elérhetővé válhatnak

---

### KRITIKUS-003: webSecurity kikapcsolva

**Fájl:** `src/main/windowManager.ts:37`

```typescript
webPreferences: {
  preload: join(__dirname, '../preload/index.js'),
  sandbox: false,
  contextIsolation: true,
  nodeIntegration: false,
  webSecurity: false, // <-- KRITIKUS PROBLÉMA
  // ...
}
```

**Probléma:** A `webSecurity: false` beállítás kikapcsolja a Same-Origin Policy-t és lehetővé teszi cross-origin kérések végrehajtását, ami súlyos biztonsági kockázatot jelent.

**Kockázatok:**
- Cross-Site Scripting (XSS) támadások
- Data exfiltration (adatszivárgás)
- Man-in-the-Middle támadások könnyebb végrehajtása

**Ajánlás:** Használjon `protocol.handle()` biztonságos megvalósítást a helyi fájlok eléréséhez `webSecurity: false` helyett.

---

### KRITIKUS-004: Sandbox kikapcsolva

**Fájl:** `src/main/windowManager.ts:34`

```typescript
webPreferences: {
  // ...
  sandbox: false, // <-- KRITIKUS PROBLÉMA
  // ...
}
```

**Probléma:** A sandbox kikapcsolása lehetővé teszi, hogy a renderer process közvetlenül hozzáférjen a rendszer erőforrásokhoz.

**Kockázatok:**
- Korlátlan fájlrendszer hozzáférés renderer process-ből
- Potenciális távoli kódfuttatás (RCE)
- Rendszer erőforrások közvetlen manipulálása

**Ajánlás:** Kapcsolja be a sandbox módot és használja az IPC-t minden rendszer művelethez.

---

## Electron Biztonsági Elemzés

### 1. Pozitív Biztonsági Intézkedések

**Megfelelően konfigurált:**

```typescript
// src/main/windowManager.ts
contextIsolation: true,   // ✓ HELYES - Elkülöníti a preload kontextust
nodeIntegration: false,   // ✓ HELYES - Megakadályozza a Node.js hozzáférést
```

### 2. Problémás Konfigurációk

| Beállítás | Érték | Ajánlott | Állapot |
|-----------|-------|----------|---------|
| `webSecurity` | `false` | `true` | **KRITIKUS** |
| `sandbox` | `false` | `true` | **KRITIKUS** |
| `contextIsolation` | `true` | `true` | ✓ OK |
| `nodeIntegration` | `false` | `false` | ✓ OK |

### 3. shell.openExternal Használat

**Fájlok:**
- `src/main/windowManager.ts:81`
- `src/main/index.ts:363`
- `src/main/index.ts:2691`

```typescript
// src/main/windowManager.ts:80-86
mainWindow.webContents.setWindowOpenHandler((details) => {
  shell.openExternal(details.url)  // Potenciális URL validation hiány
  if (details.url.includes('sso')) {
    return { action: 'allow' }
  }
  return { action: 'deny' }
})
```

**Probléma:** Az URL validáció nem elég szigorú. A `includes('sso')` ellenőrzés könnyen megkerülhető (pl. `https://malicious.com/sso-fake`).

**Ajánlás:**
```typescript
const allowedDomains = ['chaterm.ai', 'your-sso-provider.com'];
const url = new URL(details.url);
if (allowedDomains.includes(url.hostname)) {
  return { action: 'allow' }
}
```

---

## IPC és Preload Biztonsági Elemzés

### 1. Preload Script Méret

**Fájl:** `src/preload/index.ts` (41.4 KB)

**Probléma:** A preload script túl nagy és túl sok API-t tesz elérhetővé a renderer process számára.

**Kockázatok:**
- Nagyobb támadási felület
- Nehezebb auditálni
- Potenciális felesleges API expozíció

### 2. IPC Handler Példák

```typescript
// src/preload/index.ts
const chatermInsert = async (data: { sql: string; params?: unknown[] }) => {
  try {
    const result = await ipcRenderer.invoke('chaterm-insert', data)
    return result
  } catch (error) {
    return Promise.reject(error)
  }
}
```

**Pozitív:** Paraméteres lekérdezéseket használ (`params`), ami védelmet nyújt SQL injection ellen.

### 3. Gyenge Validáció

**Fájl:** `src/preload/index.ts:140-142`

```typescript
const setCookie = async (name, value, expirationDays = 7) => {
  const result = await ipcRenderer.invoke('set-cookie', name, value, expirationDays)
  return result
}
```

**Probléma:** Nincs típus validáció a bemeneti paraméterekre.

---

## Titkosítás és Kulcskezelés

### 1. Envelope Encryption Implementáció

**Fájl:** `src/main/storage/data_sync/envelope_encryption/clientSideCrypto.ts`

**Pozitívumok:**
- Kliens oldali titkosítás implementálva
- Adat kulcs rotáció támogatott
- KMS integráció
- Session kezelés

```typescript
/**
 * Security architecture:
 * 1. Data never leaves client: All sensitive data is encrypted on the client side
 * 2. Key separation: Master key in KMS, data keys are temporarily issued
 * 3. Zero trust: Server cannot see user data
 * 4. Key rotation: Supports periodic data key rotation
 * 5. Secure storage: Only stores encrypted data keys
 */
```

### 2. Potenciális Problémák

**Fájl:** `src/main/storage/data_sync/envelope_encryption/service.ts`

```typescript
// Dinamikus modul betöltés - potenciális kockázat
let ClientSideCrypto: any  // <-- 'any' típus használata
let chatermAuthAdapter: any
let config: any
```

**Probléma:** Az `any` típus használata gyengíti a típusbiztonságot.

### 3. FFmpeg.dll Integritás Ellenőrzés

**Fájl:** `src/main/index.ts:118-147`

```typescript
// [Security] Verify ffmpeg.dll integrity (Windows Only)
if (process.platform === 'win32' && process.env.IS_DEV !== 'true') {
  const KNOWN_HASH = '18B1F088C7A1261C5FEDC46EEC98F34E79655128110A6F6C0B9BF62BE22DBC95'
  // ...hash verification...
}
```

**Pozitív:** Az alkalmazás ellenőrzi a kritikus DLL-ek integritását.

---

## SSH és Hálózati Biztonság

### 1. SSH Kapcsolat Kezelés

**Fájl:** `src/main/ssh/sshHandle.ts`

```typescript
// SSH connection reuse pool
interface ReusableConnection {
  conn: any // <-- 'any' típus
  sessions: Set<string>
  host: string
  port: number
  username: string
  hasMfaAuth: boolean
}
```

### 2. Keyboard-Interactive Timeout

```typescript
// Set KeyboardInteractive authentication timeout (milliseconds)
const KeyboardInteractiveTimeout = 300000 // 5 minutes timeout
const MaxKeyboardInteractiveAttempts = 5 // Max KeyboardInteractive attempts
```

**Pozitív:** Megfelelő timeout és retry limit beállítások.

### 3. Proxy Konfiguráció Naplózása

**Fájl:** `src/main/ssh/proxy.ts:78`

```typescript
console.log(`[DEBUG] Proxy config:`, { 
  ...proxyConfig, 
  password: proxyConfig.password ? '[REDACTED]' : undefined 
})
```

**Pozitív:** A jelszó megfelelően el van rejtve a naplókban.

---

## Adatbázis és Adattárolás

### 1. SQLite Használat

**Fájl:** `src/main/storage/db/connection.ts`

**Pozitívumok:**
- better-sqlite3 használata
- Paraméteres lekérdezések
- Tranzakciók használata

```typescript
db.transaction(() => {
  const updateSortStmt = db.prepare('UPDATE user_snippet_v1 SET sort_order = ? WHERE id = ?')
  allRecords.forEach((record: any, index: number) => {
    updateSortStmt.run((index + 1) * 10, record.id)
  })
})()
```

### 2. Migráció Kezelés

```typescript
// src/main/storage/db/connection.ts
async function applyAllMigrations(db: Database.Database): Promise<void> {
  upgradeTAssetsTable(db)
  upgradeUserSnippetTable(db)
  await upgradeAgentTaskMetadataSupport(db)
  // ...
}
```

**Pozitív:** Strukturált migráció kezelés.

---

## Kód Injection és XSS

### 1. v-html Használat Problémák

**Kritikus fájlok:**

| Fájl | Sor | DOMPurify | Állapot |
|------|-----|-----------|---------|
| `markdownRenderer.vue` | 132, 181, 240, 259, 295, 311 | **NEM** | **KRITIKUS** |
| `KnowledgeCenterEditor.vue` | 11 | IGEN | ✓ OK |
| `ExtensionViewHost.vue` | 45 | **NEM** | **MAGAS** |
| `pluginDetail.vue` | 88 | **NEM** | **MAGAS** |

**Probléma:** A `markdownRenderer.vue` fájl több helyen használ `v-html` direktívát DOMPurify sanitizálás nélkül.

**Fájl:** `src/renderer/src/views/components/AiTab/components/format/markdownRenderer.vue`

```vue
<div v-html="marked(props.explanation, null)" />
<div v-html="marked('```' + (codeDetection.language || '') + '\n' + props.content + '\n```')" />
<div v-html="line.html" />
```

### 2. Helyes Implementáció Példa

**Fájl:** `src/renderer/src/views/components/Ssh/editors/KnowledgeCenterEditor.vue`

```typescript
import DOMPurify from 'dompurify'

// To avoid XSS attacks, we need to sanitize the HTML before rendering it.
return DOMPurify.sanitize(rawHtml as string)
```

---

## Parancs Végrehajtás

### 1. Security Command Manager

**Fájl:** `src/main/agent/core/security/CommandSecurityManager.ts`

**Pozitívumok:**
- Parancs validáció
- Blacklist/whitelist kezelés
- Veszélyes parancsok detektálása

```typescript
// Security configuration
securityPolicy: {
  blockCritical: true,    // Block critical dangerous commands directly
  askForMedium: true,     // Ask user for medium danger commands
  askForHigh: true,       // Ask user for high danger commands
  askForBlacklist: false  // Block blacklist commands directly
}
```

### 2. Spawn Használat

**Fájlok ahol spawn/exec használat van:**

```typescript
// src/main/ssh/sshHandle.ts:445-463
proc = spawn(replaced, [], { shell: true, cwd, env, windowsHide: true })
proc = spawn('sh', ['-c', cmdString], { cwd, env })
proc = spawn(cmd, args, { cwd, env })
```

**Figyelmeztetés:** A `shell: true` opció növeli a command injection kockázatát.

---

## Naplózás és Érzékeny Adatok

### 1. Problémás Naplózások

**Azonosított problémás naplók:**

```typescript
// src/main/ssh/jumpserver/interaction.ts:17
console.log(`[JumpServer] Sending password${context ? ` (${context})` : ''}`)

// src/main/index.ts:1865
console.log(`*** Found password (encrypted)`)

// src/renderer/src/views/auth/auth.ts:9
console.log(res, 'Get token')
```

### 2. Helyes Gyakorlat Példa

```typescript
// src/main/ssh/proxy.ts:78
console.log(`[DEBUG] Proxy config:`, { 
  ...proxyConfig, 
  password: proxyConfig.password ? '[REDACTED]' : undefined 
})

// src/main/storage/db/chaterm/assets.organization.ts:306
console.log('Final configuration:', { 
  ...finalConfig, 
  privateKey: finalConfig.privateKey ? '[HIDDEN]' : undefined 
})
```

---

## Anti-Patternek és Problémás Minták

### ÖSSZEFOGLALÓ TÁBLA

| # | Probléma | Súlyosság | Fájl | Ajánlás |
|---|----------|-----------|------|---------|
| 1 | **Jelszavak plaintext tárolása** | **KRITIKUS** | `assets.mutations.ts` | Titkosítsa a jelszavakat mentés előtt |
| 2 | **Export plaintext jelszavakkal** | **KRITIKUS** | `assetConfig.vue:465` | Ne exportáljon jelszavakat vagy titkosítsa |
| 3 | `webSecurity: false` | **KRITIKUS** | `windowManager.ts:37` | Kapcsolja be és használjon protokoll handlert |
| 4 | `sandbox: false` | **KRITIKUS** | `windowManager.ts:34` | Kapcsolja be a sandbox módot |
| 5 | v-html DOMPurify nélkül | **MAGAS** | `markdownRenderer.vue` | Használjon DOMPurify-t |
| 6 | Gyenge URL validáció | **MAGAS** | `windowManager.ts:82` | Implementáljon whitelist alapú validációt |
| 7 | `any` típus használata | **KÖZEPES** | Több fájl | Használjon megfelelő típusokat |
| 8 | Érzékeny adat naplózás | **KÖZEPES** | Több fájl | Távolítsa el vagy maszkolja |
| 9 | Túl nagy preload script | **KÖZEPES** | `preload/index.ts` | Bontsa kisebb modulokra |
| 10 | `shell: true` spawn-nál | **KÖZEPES** | `sshHandle.ts` | Kerülje vagy validálja a bemenetet |

---

### ANTI-PATTERN #1: Jelszavak Plaintext Tárolása

**Helyszínek:**
- `src/main/storage/db/chaterm/assets.mutations.ts`
- `src/renderer/src/assets/db/db_chaterm.js`

```typescript
// ❌ ROSSZ GYAKORLAT - Plaintext jelszó tárolás
const result = insertStmt.run(
  form.label,
  form.ip,
  uuid,
  form.auth_type,
  form.port,
  form.username,
  form.password,        // <-- TITKOSÍTATLAN!
  form.keyChain,
  // ...
)
```

**Megoldás:**
```typescript
// ✓ JÓ GYAKORLAT - Titkosított jelszó tárolás
import { encrypt, decrypt } from './crypto-utils'

// Mentéskor titkosítás
const encryptedPassword = await encrypt(form.password)
const result = insertStmt.run(
  // ...
  encryptedPassword,    // <-- TITKOSÍTOTT
  // ...
)

// Olvasáskor visszafejtés
const asset = stmt.get(uuid)
asset.password = await decrypt(asset.password)
```

**Ajánlott titkosítási megközelítés:**
1. **Electron safeStorage API** használata (platform-specifikus kulcstároló)
2. **AES-256-GCM** titkosítás egy felhasználó-specifikus kulccsal
3. A kulcs származtatása a felhasználó jelszavából (PBKDF2/Argon2)

---

### ANTI-PATTERN #2: Export Plaintext Jelszavakkal

**Helyszín:** `src/renderer/src/views/components/LeftTab/config/assetConfig.vue:465-517`

```typescript
// ❌ ROSSZ GYAKORLAT - Jelszó export
allAssets.push({
  username: node.username,
  password: node.password || '',  // <-- PLAINTEXT EXPORT!
  // ...
})
```

**Megoldás 1 - Jelszó kihagyása:**
```typescript
// ✓ JÓ GYAKORLAT - Ne exportáljon jelszót
allAssets.push({
  username: node.username,
  // password nem exportálva
  passwordHint: '***',  // Jelezze, hogy van jelszó
  // ...
})
```

**Megoldás 2 - Titkosított export:**
```typescript
// ✓ JÓ GYAKORLAT - Titkosított export jelszóval védve
const exportPassword = await promptForExportPassword()
const encryptedData = await encryptWithPassword(allAssets, exportPassword)
downloadFile(encryptedData, 'chaterm-assets-encrypted.enc')
```

---

### ANTI-PATTERN #3: webSecurity Kikapcsolás

**Helyszín:** `src/main/windowManager.ts:37`

```typescript
// ❌ ROSSZ GYAKORLAT
webPreferences: {
  webSecurity: false, // Kikapcsolja a Same-Origin Policy-t
}
```

**Megoldás:**
```typescript
// ✓ JÓ GYAKORLAT - Használjon custom protocol handlert
protocol.handle('local-resource', (request) => {
  // Biztonságos fájl kiszolgálás
})

webPreferences: {
  webSecurity: true,
}
```

---

### ANTI-PATTERN #4: Sandbox Kikapcsolás

**Helyszín:** `src/main/windowManager.ts:34`

```typescript
// ❌ ROSSZ GYAKORLAT
webPreferences: {
  sandbox: false,
}
```

**Megoldás:**
```typescript
// ✓ JÓ GYAKORLAT
webPreferences: {
  sandbox: true,
}
// Minden rendszer műveletet IPC-n keresztül végezzen
```

---

### ANTI-PATTERN #5: v-html DOMPurify Nélkül

**Helyszín:** `src/renderer/src/views/components/AiTab/components/format/markdownRenderer.vue`

```vue
<!-- ❌ ROSSZ GYAKORLAT -->
<div v-html="marked(props.explanation, null)" />
```

**Megoldás:**
```typescript
// ✓ JÓ GYAKORLAT
import DOMPurify from 'dompurify'

const sanitizedHtml = computed(() => {
  return DOMPurify.sanitize(marked(props.explanation, null))
})
```

```vue
<div v-html="sanitizedHtml" />
```

---

### ANTI-PATTERN #6: Gyenge URL Validáció

**Helyszín:** `src/main/windowManager.ts:80-86`

```typescript
// ❌ ROSSZ GYAKORLAT
if (details.url.includes('sso')) {
  return { action: 'allow' }
}
```

**Megoldás:**
```typescript
// ✓ JÓ GYAKORLAT
const ALLOWED_DOMAINS = ['chaterm.ai', 'auth.chaterm.ai', 'sso-provider.com']

try {
  const url = new URL(details.url)
  if (ALLOWED_DOMAINS.includes(url.hostname)) {
    return { action: 'allow' }
  }
} catch (e) {
  // Invalid URL
}
return { action: 'deny' }
```

---

### ANTI-PATTERN #7: 'any' Típus Használata Biztonsági Kódban

**Helyszínek:**
- `src/main/storage/data_sync/envelope_encryption/service.ts`
- `src/main/ssh/sshHandle.ts`

```typescript
// ❌ ROSSZ GYAKORLAT
let ClientSideCrypto: any
let chatermAuthAdapter: any

interface ReusableConnection {
  conn: any // SSH Client
}
```

**Megoldás:**
```typescript
// ✓ JÓ GYAKORLAT
import type { Client } from 'ssh2'
import type { ClientSideCryptoInterface } from './types'

let ClientSideCrypto: ClientSideCryptoInterface
let chatermAuthAdapter: AuthAdapterInterface

interface ReusableConnection {
  conn: Client
}
```

---

### ANTI-PATTERN #8: Érzékeny Adatok Naplózása

**Helyszínek:**
- `src/main/ssh/jumpserver/interaction.ts:17`
- `src/main/index.ts:1865`
- `src/renderer/src/views/auth/auth.ts:9`

```typescript
// ❌ ROSSZ GYAKORLAT
console.log(`[JumpServer] Sending password${context ? ` (${context})` : ''}`)
console.log(`*** Found password (encrypted)`)
console.log(res, 'Get token')
```

**Megoldás:**
```typescript
// ✓ JÓ GYAKORLAT
console.log('[JumpServer] Sending password [REDACTED]')
console.log('[Auth] Token received [REDACTED]')

// Vagy használjon strukturált naplózást
logger.info('Authentication attempt', { 
  userId: user.id, 
  // NE naplózza: password, token, apiKey
})
```

---

### ANTI-PATTERN #9: Túl Nagy Preload Script

**Helyszín:** `src/preload/index.ts` (41.4 KB)

**Probléma:**
- Nehezen auditálható
- Nagy támadási felület
- Sok expozált API

**Megoldás:**
```typescript
// ✓ JÓ GYAKORLAT - Moduláris preload
// preload/ssh.ts
export const sshApi = {
  connect: (params: SSHConnectParams) => ipcRenderer.invoke('ssh:connect', params),
  disconnect: (id: string) => ipcRenderer.invoke('ssh:disconnect', id),
}

// preload/storage.ts
export const storageApi = {
  get: (key: string) => ipcRenderer.invoke('storage:get', key),
  set: (key: string, value: any) => ipcRenderer.invoke('storage:set', key, value),
}

// preload/index.ts
import { sshApi } from './ssh'
import { storageApi } from './storage'

contextBridge.exposeInMainWorld('chaterm', {
  ssh: sshApi,
  storage: storageApi,
})
```

---

### ANTI-PATTERN #10: shell: true Spawn Használat

**Helyszín:** `src/main/ssh/sshHandle.ts:445`

```typescript
// ❌ ROSSZ GYAKORLAT - Command injection kockázat
proc = spawn(replaced, [], { shell: true, cwd, env, windowsHide: true })
```

**Megoldás:**
```typescript
// ✓ JÓ GYAKORLAT - Kerülje a shell: true opciót
import { escapeShellArg } from './utils/shell-escape'

const args = command.split(' ').map(escapeShellArg)
proc = spawn(args[0], args.slice(1), { cwd, env, windowsHide: true })
```

---

## Ajánlások

### Azonnali Teendők (P0 - Kritikus)

1. **Jelszavak Titkosítása a Helyi Adatbázisban**
   - Implementáljon AES-256-GCM titkosítást a jelszavakhoz
   - Használja az Electron `safeStorage` API-t a titkosítási kulcs biztonságos tárolásához
   - Titkosítsa a `t_assets.password`, `t_asset_chains.chain_private_key` és `t_asset_chains.passphrase` mezőket
   - Példa implementáció:
     ```typescript
     import { safeStorage } from 'electron'
     
     // Titkosítás
     const encrypted = safeStorage.encryptString(password)
     
     // Visszafejtés
     const decrypted = safeStorage.decryptString(encrypted)
     ```

2. **Export Jelszó Védelem**
   - Az export funkció ne exportáljon jelszavakat plaintext-ben
   - Implementáljon titkosított export opciót jelszó védelemmel
   - Vagy hagyja ki a jelszavakat az exportból és kérjen újbóli bevitelt importáláskor

3. **webSecurity Engedélyezése**
   - Módosítsa a `windowManager.ts` fájlt
   - Implementáljon biztonságos protocol handlert a helyi fájlokhoz

4. **Sandbox Engedélyezése**
   - Kapcsolja be a sandbox módot
   - Migrálja a közvetlen fájlrendszer műveleteket IPC-re

5. **DOMPurify Implementálása**
   - Adjon hozzá DOMPurify-t minden v-html használathoz
   - Különösen a `markdownRenderer.vue` fájlban

### Rövid Távú Teendők (P1 - Magas)

1. **URL Validáció Erősítése**
   - Implementáljon whitelist alapú domain validációt
   - Használjon URL parser-t a string manipuláció helyett

2. **Preload Script Refaktorálás**
   - Bontsa kisebb, célzott modulokra
   - Minimalizálja az expozált API-kat

3. **Naplózás Auditálása**
   - Távolítsa el az érzékeny adatokat tartalmazó naplókat
   - Implementáljon strukturált naplózást

### Hosszú Távú Teendők (P2 - Közepes)

1. **Típusbiztonság Javítása**
   - Cserélje le az `any` típusokat megfelelő interfészekre
   - Engedélyezze a strict TypeScript módot

2. **Security Audit Automatizálása**
   - Adjon hozzá SAST eszközöket a CI/CD-hez
   - Implementáljon dependency scanning-et

3. **Dokumentáció Frissítése**
   - Frissítse a SECURITY.md fájlt
   - Dokumentálja a biztonsági best practice-eket

---

## Referenciák

- [Electron Security Best Practices](https://www.electronjs.org/docs/latest/tutorial/security)
- [OWASP Electron Security Guidelines](https://owasp.org/www-project-electron-security/)
- [DOMPurify Documentation](https://github.com/cure53/DOMPurify)
- [Node.js Security Best Practices](https://nodejs.org/en/docs/guides/security/)

---

**Dokumentum verzió:** 1.1  
**Utolsó frissítés:** 2026-02-02  
**Szerző:** Security Analysis Agent

### Változásnapló

- **v1.1** (2026-02-02): Hozzáadva a jelszó plaintext tárolás és export problémák részletes elemzése
- **v1.0** (2026-02-02): Kezdeti biztonsági elemzés
