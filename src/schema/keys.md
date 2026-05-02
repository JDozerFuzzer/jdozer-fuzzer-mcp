# 📚 JDozerFuzzer - Key Design & Database Schema Documentation

## 📋 Índice
1. [Introducción](#introducción)
2. [Estructura General de Keys](#estructura-general-de-keys)
3. [Tipos de Keys](#tipos-de-keys)
4. [Jerarquía y Relaciones](#jerarquía-y-relaciones)
5. [Patrones y Validación](#patrones-y-validación)
6. [Ejemplos por Tipo](#ejemplos-por-tipo)
7. [Consultas y Operaciones](#consultas-y-operaciones)
8. [Mejores Prácticas](#mejores-prácticas)

---

## 🎯 Introducción

JDozerFuzzer utiliza un sistema de **keys jerárquicas** basado en el prefijo `JDF` (JDozerFuzzer) para organizar y almacenar datos en la base de datos. Este diseño permite:

- **Escaneo eficiente** por prefijos
- **Relaciones claras** entre entidades
- **Particionamiento natural** de datos
- **Consultas por rangos** en bases de datos clave-valor

### Formato Base
```
JDF:{componentes}:{subcomponentes}
```

---

## 🏗️ Estructura General de Keys

### Componentes Comunes

| Componente | Formato | Descripción | Ejemplo |
|------------|---------|-------------|---------|
| `JDF` | Literal | Prefijo fijo identificador de JDozerFuzzer | `JDF` |
| `FuzzerId` | UUID v4 | Identificador único de la instancia del fuzzer | `3edb69ad-3a43-4e20-a081-879d615e5635` |
| `OperationId` | String | Identificador de la operación OpenAPI | `addPet`, `deletePet` |
| `CaseId` | UUID v4 | Identificador único del caso de prueba | `00599661-cce0-449b-a24e-82374f584b37` |
| `VectorId` | Integer | Identificador numérico del vector de ataque | `100`, `12`, `495` |
| `Type` | String | Tipo de registro (`FZZ`, `AUD`, `OP`, `VEC`) | `FZZ`, `AUD`, `OP`, `VEC` |

---

## 🔑 Tipos de Keys

### 1. **Keys Raíz (Fuzzer Instance)**
Almacena metadatos básicos de la instancia del fuzzer.

```
Formato: JDF:{FuzzerId}
Patrón: ^JDF:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$

Ejemplo: JDF:3edb69ad-3a43-4e20-a081-879d615e5635
```

**Datos asociados:**
- Fecha de creación
- Configuración del fuzzer
- Estado de la ejecución
- Estadísticas globales

---

### 2. **Keys de Operaciones (Operations)**
Almacena información sobre las operaciones OpenAPI probadas.

```
Formato: JDF:{FuzzerId}:OP:{OperationId}
Patrón: ^JDF:[0-9a-f-]+:OP:[^:]+$

Ejemplos:
  JDF:3edb69ad-3a43-4e20-a081-879d615e5635:OP:addPet
  JDF:3edb69ad-3a43-4e20-a081-879d615e5635:OP:deletePet
  JDF:3edb69ad-3a43-4e20-a081-879d615e5635:OP:findPetsByStatus
```

**Datos asociados:**
- Schema OpenAPI de la operación
- Método HTTP
- Path del endpoint
- Parámetros requeridos
- Estadísticas por operación

---

### 3. **Keys de Pruebas Fuzzing (Request/Response)**
Almacena los datos completos de request/response de cada prueba.

```
Formato: JDF:{FuzzerId}:FZZ:{OperationId}:{CaseId}
Patrón: ^JDF:[0-9a-f-]+:FZZ:[^:]+:[0-9a-f-]+$

Ejemplos:
  JDF:3edb69ad-3a43-4e20-a081-879d615e5635:FZZ:addPet:00599661-cce0-449b-a24e-82374f584b37
  JDF:3edb69ad-3a43-4e20-a081-879d615e5635:FZZ:deletePet:0154ece8-6e41-48c8-89f1-70e452bb0f0f
  JDF:3edb69ad-3a43-4e20-a081-879d615e5635:FZZ:findPetsByStatus:0749cf99-5fe5-4361-90d3-d10818696b5e
```

**Datos asociados:**
- Request completo (headers, body, method)
- Response completo (status, headers, body)
- Timings y métricas
- Mutaciones aplicadas
- Vector ID utilizado

---

### 4. **Keys de Auditoría (Analysis Results)**
Almacena los resultados del análisis post-procesamiento.

```
Formato: JDF:{FuzzerId}:AUD:{OperationId}:{CaseId}
Patrón: ^JDF:[0-9a-f-]+:AUD:[^:]+:[0-9a-f-]+$

Ejemplos:
  JDF:3edb69ad-3a43-4e20-a081-879d615e5635:AUD:addPet:00599661-cce0-449b-a24e-82374f584b37
  JDF:3edb69ad-3a43-4e20-a081-879d615e5635:AUD:deletePet:0154ece8-6e41-48c8-89f1-70e452bb0f0f
  JDF:3edb69ad-3a43-4e20-a081-879d615e5635:AUD:findPetsByStatus:0749cf99-5fe5-4361-90d3-d10818696b5e
```

**Datos asociados:**
- Validación de schema OpenAPI
- Detección de vulnerabilidades
- Indicadores de análisis
- Severidad y confianza
- Recomendaciones de remediación

---

### 5. **Keys de Vectores de Ataque (Attack Vectors)**
Almacena la biblioteca de vectores de ataque disponibles.

```
Formato: JDF:VEC:{VectorId}
Patrón: ^JDF:VEC:\d+$

Ejemplos:
  JDF:VEC:1
  JDF:VEC:12
  JDF:VEC:100
  JDF:VEC:300
  JDF:VEC:495
```

**Datos asociados:**
- Descripción del vector
- Payload (base64)
- Categoría y subcategoría
- Severidad por defecto
- Técnica y contexto
- Referencias CWE/OWASP

---

## 🌳 Jerarquía y Relaciones

### Diagrama de Relaciones

```
JDF:{FuzzerId} (Raíz)
│
├── JDF:{FuzzerId}:OP:{OperationId} (Operaciones)
│   │
│   ├── JDF:{FuzzerId}:FZZ:{OperationId}:{CaseId} (Pruebas Fuzzing)
│   │   │
│   │   └── JDF:{FuzzerId}:AUD:{OperationId}:{CaseId} (Auditoría)
│   │
│   └── (múltiples CaseId por OperationId)
│
└── JDF:VEC:{VectorId} (Vectores - global, no asociado a fuzzer)

└── (múltiples operaciones por fuzzer)
```

### Relaciones Clave

| Relación | Tipo | Descripción |
|----------|------|-------------|
| `FuzzerId → Operations` | 1:N | Un fuzzer tiene múltiples operaciones |
| `OperationId → Cases` | 1:N | Una operación tiene múltiples casos de prueba |
| `CaseId → FZZ` | 1:1 | Un caso tiene un registro de fuzzing |
| `CaseId → AUD` | 1:1 | Un caso tiene un registro de auditoría |
| `FZZ → VectorId` | N:1 | Múltiples pruebas pueden usar el mismo vector |

---

## 🔍 Patrones y Validación

### Tabla de Patrones Completos

| Tipo | Patrón Regex | Ejemplo Válido |
|------|--------------|----------------|
| **Raíz** | `^JDF:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` | `JDF:123e4567-e89b-12d3-a456-426614174000` |
| **Operación** | `^JDF:[0-9a-f-]+:OP:[^:]+$` | `JDF:3edb69ad-3a43-4e20-a081-879d615e5635:OP:addPet` |
| **Fuzzing** | `^JDF:[0-9a-f-]+:FZZ:[^:]+:[0-9a-f-]+$` | `JDF:3edb69ad-3a43-4e20-a081-879d615e5635:FZZ:addPet:00599661-cce0-449b-a24e-82374f584b37` |
| **Auditoría** | `^JDF:[0-9a-f-]+:AUD:[^:]+:[0-9a-f-]+$` | `JDF:3edb69ad-3a43-4e20-a081-879d615e5635:AUD:addPet:00599661-cce0-449b-a24e-82374f584b37` |
| **Vector** | `^JDF:VEC:\d+$` | `JDF:VEC:495` |

### Validación de UUID

```javascript
// Patrón UUID v4 completo
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Ejemplos válidos
"3edb69ad-3a43-4e20-a081-879d615e5635"  ✅
"00599661-cce0-449b-a24e-82374f584b37"  ✅
"123e4567-e89b-12d3-a456-426614174000"  ✅
```

---

## 📝 Ejemplos por Tipo

### Ejemplo 1: Fuzzer Completo con Múltiples Operaciones

```
# Fuzzer Instance
JDF:3edb69ad-3a43-4e20-a081-879d615e5635

# Operations (3)
JDF:3edb69ad-3a43-4e20-a081-879d615e5635:OP:addPet
JDF:3edb69ad-3a43-4e20-a081-879d615e5635:OP:deletePet
JDF:3edb69ad-3a43-4e20-a081-879d615e5635:OP:findPetsByStatus

# Fuzzing Cases (3)
JDF:3edb69ad-3a43-4e20-a081-879d615e5635:FZZ:addPet:00599661-cce0-449b-a24e-82374f584b37
JDF:3edb69ad-3a43-4e20-a081-879d615e5635:FZZ:deletePet:0154ece8-6e41-48c8-89f1-70e452bb0f0f
JDF:3edb69ad-3a43-4e20-a081-879d615e5635:FZZ:findPetsByStatus:0749cf99-5fe5-4361-90d3-d10818696b5e

# Audit Cases (3)
JDF:3edb69ad-3a43-4e20-a081-879d615e5635:AUD:addPet:00599661-cce0-449b-a24e-82374f584b37
JDF:3edb69ad-3a43-4e20-a081-879d615e5635:AUD:deletePet:0154ece8-6e41-48c8-89f1-70e452bb0f0f
JDF:3edb69ad-3a43-4e20-a081-879d615e5635:AUD:findPetsByStatus:0749cf99-5fe5-4361-90d3-d10818696b5e
```

### Ejemplo 2: Vectores de Ataque Globales

```
# Vector Library (global, no asociado a fuzzer específico)
JDF:VEC:1       # XSS básico
JDF:VEC:12      # SQL injection
JDF:VEC:100     # Path traversal
JDF:VEC:300     # Command injection
JDF:VEC:495     # XML bomb attack
```

---

## 🔎 Consultas y Operaciones

### Redis CLI Examples

```bash
# 1. Obtener todas las keys de un fuzzer
KEYS JDF:3edb69ad-3a43-4e20-a081-879d615e5635*

# 2. Obtener todas las operaciones de un fuzzer
KEYS JDF:3edb69ad-3a43-4e20-a081-879d615e5635:OP:*

# 3. Obtener todos los casos de fuzzing de una operación
KEYS JDF:3edb69ad-3a43-4e20-a081-879d615e5635:FZZ:addPet:*

# 4. Obtener todas las auditorías de un fuzzer
KEYS JDF:3edb69ad-3a43-4e20-a081-879d615e5635:AUD:*

# 5. Obtener vectores por rango
KEYS JDF:VEC:[1-500]

# 6. Obtener casos específicos por CaseId
KEYS JDF:*:*:*:00599661-cce0-449b-a24e-82374f584b37
```

### Node.js Query Examples

```typescript
class JDozerKeyManager {
  private prefix = 'JDF';
  
  // Generar key raíz
  getFuzzerKey(fuzzerId: string): string {
    return `${this.prefix}:${fuzzerId}`;
  }
  
  // Generar key de operación
  getOperationKey(fuzzerId: string, operationId: string): string {
    return `${this.prefix}:${fuzzerId}:OP:${operationId}`;
  }
  
  // Generar key de fuzzing
  getFuzzingKey(fuzzerId: string, operationId: string, caseId: string): string {
    return `${this.prefix}:${fuzzerId}:FZZ:${operationId}:${caseId}`;
  }
  
  // Generar key de auditoría
  getAuditKey(fuzzerId: string, operationId: string, caseId: string): string {
    return `${this.prefix}:${fuzzerId}:AUD:${operationId}:${caseId}`;
  }
  
  // Generar key de vector
  getVectorKey(vectorId: number): string {
    return `${this.prefix}:VEC:${vectorId}`;
  }
  
  // Extraer componentes de una key
  parseKey(key: string): {
    type: 'ROOT' | 'OPERATION' | 'FUZZING' | 'AUDIT' | 'VECTOR';
    fuzzerId?: string;
    operationId?: string;
    caseId?: string;
    vectorId?: number;
  } {
    const parts = key.split(':');
    
    if (parts.length === 2 && parts[0] === this.prefix) {
      return { type: 'ROOT', fuzzerId: parts[1] };
    }
    
    if (parts.length === 4 && parts[0] === this.prefix && parts[2] === 'OP') {
      return { type: 'OPERATION', fuzzerId: parts[1], operationId: parts[3] };
    }
    
    if (parts.length === 5 && parts[0] === this.prefix && parts[2] === 'FZZ') {
      return { type: 'FUZZING', fuzzerId: parts[1], operationId: parts[3], caseId: parts[4] };
    }
    
    if (parts.length === 5 && parts[0] === this.prefix && parts[2] === 'AUD') {
      return { type: 'AUDIT', fuzzerId: parts[1], operationId: parts[3], caseId: parts[4] };
    }
    
    if (parts.length === 3 && parts[0] === this.prefix && parts[1] === 'VEC') {
      return { type: 'VECTOR', vectorId: parseInt(parts[2]) };
    }
    
    throw new Error(`Invalid key format: ${key}`);
  }
  
  // Obtener todas las operaciones de un fuzzer (SCAN pattern)
  async scanOperations(redis: any, fuzzerId: string): Promise<string[]> {
    const pattern = `${this.prefix}:${fuzzerId}:OP:*`;
    const keys: string[] = [];
    let cursor = '0';
    
    do {
      const [nextCursor, results] = await redis.scan(cursor, 'MATCH', pattern, 'COUNT', 100);
      cursor = nextCursor;
      keys.push(...results);
    } while (cursor !== '0');
    
    return keys;
  }
  
  // Obtener casos por rango de tiempo (usando sorted sets)
  async getCasesByTimeRange(redis: any, fuzzerId: string, startTime: number, endTime: number): Promise<string[]> {
    const key = `${this.prefix}:${fuzzerId}:timeline`;
    return await redis.zrangebyscore(key, startTime, endTime);
  }
}
```

---

## 📊 Mejores Prácticas

### 1. **Estructura de Datos por Key**

```javascript
// Ejemplo de estructura para key de fuzzing
{
  "request": { /* request completo */ },
  "response": { /* response completo */ },
  "mutations": { /* mutaciones aplicadas */ },
  "timings": { /* métricas de tiempo */ },
  "vectorId": 495,
  "timestamp": 1776808472679
}

// Ejemplo de estructura para key de auditoría
{
  "findings": [ /* security findings */ ],
  "indicators": [ /* analysis indicators */ ],
  "validation": { /* openapi validation */ },
  "summary": { /* summary statistics */ },
  "timestamp": 1776808472679
}
```

### 2. **Índices y Optimización**

```javascript
// Crear índices para búsquedas frecuentes
// Sorted Set por timestamp
const timelineKey = `JDF:${fuzzerId}:timeline`;
await redis.zadd(timelineKey, timestamp, caseId);

// Set por operationId
const operationSetKey = `JDF:${fuzzerId}:ops:${operationId}`;
await redis.sadd(operationSetKey, caseId);

// Set por vectorId
const vectorSetKey = `JDF:VEC:${vectorId}:cases`;
await redis.sadd(vectorSetKey, `${fuzzerId}:${caseId}`);
```

### 3. **Expiración y Limpieza**

```javascript
// Establecer TTL para datos temporales
const ttlConfig = {
  'FZZ': 7 * 24 * 60 * 60,  // 7 días para datos de fuzzing
  'AUD': 30 * 24 * 60 * 60,  // 30 días para auditorías
  'OP': 90 * 24 * 60 * 60,   // 90 días para operaciones
  'VEC': -1                   // Vectores: permanente
};

// Aplicar TTL al guardar
await redis.setex(key, ttlConfig[type], JSON.stringify(data));
```

### 4. **Patrones de Escaneo Recomendados**

```javascript
// ❌ EVITAR: SCAN sin prefijo específico
await redis.scan(0, 'MATCH', '*', 'COUNT', 1000);

// ✅ RECOMENDADO: SCAN con prefijo específico
await redis.scan(0, 'MATCH', `JDF:${fuzzerId}:FZZ:*`, 'COUNT', 100);

// ✅ MEJOR: Usar índices secundarios
await redis.smembers(`JDF:${fuzzerId}:ops:${operationId}`);
```

### 5. **Nombres de Keys Consistentes**

| Regla | Ejemplo |
|-------|---------|
| Usar mayúsculas para tipos | `FZZ`, `AUD`, `OP`, `VEC` |
| Usar minúsculas para operationId | `addPet`, `deletePet` |
| UUID en minúsculas | `3edb69ad-3a43-4e20-a081-879d615e5635` |
| Sin espacios ni caracteres especiales | Solo letras, números, guiones y dos puntos |

---

## 🚀 Conclusión

El sistema de keys de JDozerFuzzer proporciona:

- **Jerarquía clara** para organizar datos de pruebas
- **Escaneo eficiente** por prefijos en bases de datos clave-valor
- **Relaciones explícitas** entre entidades
- **Particionamiento natural** por instancia de fuzzer
- **Extensibilidad** para nuevos tipos de datos

Esta estructura permite consultas rápidas y mantenibilidad a medida que la plataforma crece.