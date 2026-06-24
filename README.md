# 🛡️ SOC Incident Response Platform — AWS CloudTrail Detection System

> **Proyecto Universitario** — Sistema de Centro de Operaciones de Seguridad (SOC) que monitorea eventos de AWS en tiempo real, correlaciona amenazas y genera tickets de incidentes automáticamente.

[![C++20](https://img.shields.io/badge/C++-20-00599C?style=flat-square&logo=c%2B%2B)](https://isocpp.org)
[![Drogon](https://img.shields.io/badge/Drogon-1.9.13-8A2BE2?style=flat-square)](https://github.com/drogonframework/drogon)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&logo=docker)](docker-compose.yml)
[![Terraform](https://img.shields.io/badge/Terraform-AWS-7B42BC?style=flat-square&logo=terraform)](terraform/)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

---

## 📋 ¿Qué es este sistema?

Este proyecto simula un **SOC (Security Operations Center)** real que:

1. **Ingesta logs de AWS** (CloudTrail + GuardDuty) en tiempo real via EventBridge → Lambda
2. **Detecta patrones de ataque** usando un motor de correlación de eventos
3. **Genera tickets de incidente** automáticamente con severidad, MITRE ATT&CK y risk score
4. **Muestra todo en un dashboard** cyberpunk en tiempo real via WebSocket

Está diseñado específicamente para detectar el ataque del tipo **Capital One 2019** (SSRF → robo de credenciales IAM de EC2 → exfiltración masiva de S3).

---

## 🏗️ Arquitectura del Sistema

```
┌─────────────────────────────────────────────────────────────────┐
│                         AWS Cloud                               │
│                                                                 │
│  EC2 / IAM / S3       CloudTrail         EventBridge            │
│  (genera eventos) ──► (captura logs) ──► (filtra y enruta)     │
│                                               │                 │
│                                               ▼                 │
│                                         Lambda Function         │
│                                    (normaliza + firma + envía)  │
│                                               │                 │
│                                               ▼                 │
│                              ┌─────────────────────────┐        │
│                              │   ECS Fargate (Backend) │        │
│                              │   C++20 + Drogon HTTP   │        │
│                              │   SQLite + WebSocket     │        │
│                              └─────────────────────────┘        │
│                                               │                 │
│                              ┌─────────────────────────┐        │
│                              │   S3 Static Website     │        │
│                              │   SOC Dashboard Frontend │        │
│                              └─────────────────────────┘        │
└─────────────────────────────────────────────────────────────────┘
```

---

## 📁 Estructura del Proyecto

```
ticketing-system-aws/
│
├── 📂 src/                          # Backend C++20 (servidor HTTP)
│   ├── main.cpp                     # Punto de entrada: configura Drogon, registra rutas
│   ├── config.h                     # Lee variables de entorno desde .env
│   ├── database.h                   # Inicializa SQLite con sqlite-orm, crea tablas
│   ├── seed.h                       # Datos iniciales de demostración al arrancar
│   │
│   ├── 📂 models/
│   │   ├── incident.h               # Modelo: Incidente de seguridad (ticket_id, severity, MITRE)
│   │   └── soc_models.h             # Modelos: AwsEvent, IoC, CorrelationRule, Evidence, Timeline
│   │
│   ├── 📂 controllers/
│   │   ├── incident_controller.*    # API REST: CRUD de incidentes (/api/v1/incidents)
│   │   ├── soc_controller.*         # API REST: ingestión de eventos, simulador, reglas
│   │   ├── soc_ws_controller.*      # WebSocket: alertas en tiempo real al dashboard
│   │   └── swagger_controller.*     # Documentación interactiva de la API en /api/docs
│   │
│   └── 📂 services/
│       ├── soc_service.*            # Orquestador principal: ingesta → correlación → incidente
│       ├── correlation_engine.*     # Motor: busca eventos relacionados por IP/usuario/tiempo
│       ├── detection_engine.*       # Mapea eventos a risk scores y técnicas MITRE ATT&CK
│       ├── incident_service.*       # CRUD de incidentes sobre la base de datos
│       └── security_service.*       # Validación de firmas HMAC-SHA256 (anti-spoofing)
│
├── 📂 frontend/
│   └── index.html                   # Dashboard SPA (HTML+CSS+JS puro, tema cyberpunk)
│                                    # Incluye: tabla de incidentes, log de eventos AWS,
│                                    # gestión de reglas de correlación, simulador de ataques
│
├── 📂 lambda/
│   └── lambda_function.py           # Función AWS Lambda que:
│                                    #  1. Recibe eventos de EventBridge (CloudTrail/GuardDuty)
│                                    #  2. Normaliza el formato del evento
│                                    #  3. Calcula risk score inicial
│                                    #  4. Firma el payload con HMAC-SHA256
│                                    #  5. Reenvía al backend ECS via HTTP POST
│
├── 📂 terraform/                    # Infraestructura como código (IaC)
│   ├── main.tf                      # VPC, subnets, Security Groups, ALB
│   ├── ecs.tf                       # ECS Cluster + Fargate Task + Service
│   ├── ecr.tf                       # Repositorio privado de imágenes Docker
│   ├── lambda.tf                    # Función Lambda + permisos IAM
│   ├── eventbridge.tf               # Reglas para capturar CloudTrail y GuardDuty
│   ├── cloudtrail.tf                # Trail de auditoría habilitado en S3
│   ├── s3.tf                        # Bucket para el frontend estático
│   ├── iam.tf                       # Roles y políticas IAM necesarios
│   ├── variables.tf                 # Variables configurables (región, tamaño, etc.)
│   ├── outputs.tf                   # URLs de salida (ALB, frontend, Lambda)
│   └── terraform.tfvars.example     # Plantilla de variables — copia a terraform.tfvars
│
├── 📂 tests/
│   ├── test_correlation.cpp         # Tests unitarios del motor de correlación (Catch2)
│   └── integration_test.py          # Tests de integración contra el servidor HTTP real
│
├── Dockerfile                       # Imagen multi-stage: compila C++ con vcpkg en Debian
├── docker-compose.yml               # Levanta el backend localmente con un solo comando
├── CMakeLists.txt                   # Configuración de compilación CMake
├── vcpkg.json                       # Dependencias C++ fijadas por versión
├── .env.example                     # Plantilla de variables de entorno — copia a .env
├── DEPLOY.md                        # 📖 Guía paso a paso para desplegar en AWS
└── README.md                        # Este archivo
```

---

## 🧠 ¿Cómo funciona la detección de ataques?

### Flujo completo de un evento

```
Evento en AWS (ej: alguien hace GetObject en S3)
         │
         ▼
CloudTrail lo registra → EventBridge lo captura
         │
         ▼
Lambda normaliza el evento:
  - Calcula risk score base (GetObject = 30/100)
  - Determina severidad (MEDIUM)
  - Firma con HMAC-SHA256
  - Reenvía al backend
         │
         ▼
Backend (soc_service.cpp) recibe el evento:
  - Lo guarda en SQLite (tabla aws_events)
  - Ejecuta el Motor de Correlación
         │
         ▼
Motor de Correlación analiza:
  ¿Es parte de una secuencia conocida? (ej: AssumeRole → ListBuckets → GetObject)
  ¿Viene de una IP externa usando credenciales temporales?
  ¿Supera el umbral de eventos en la ventana de tiempo?
         │
         ▼ (si detecta amenaza)
Genera Incidente automáticamente:
  - ticket_id: TKT-2026-XXXXX
  - severity: CRITICAL / HIGH / MEDIUM / LOW
  - mitre_attack: TA0001, TA0006, TA0007, TA0010
  - risk_score: 0-100
  - Timeline, Evidencias, Notificaciones
         │
         ▼
WebSocket broadcast → Dashboard se actualiza en tiempo real
```

---

## 🎯 Ataques que detecta

| Nombre | Descripción | MITRE | Severidad |
|--------|-------------|-------|-----------|
| **Capital One Style Attack** | SSRF → robo de credenciales EC2 → AssumeRole externo → ListBuckets → GetObject masivo en S3 sensible | TA0001, TA0006, TA0007, TA0010 | CRITICAL |
| **IAM Backdoor** | Creación de usuario IAM → AccessKey → AttachPolicy de administrador | TA0003, TA0004 | HIGH |
| **S3 Data Exfiltration** | Descarga masiva de objetos S3 desde IP externa | TA0010 | HIGH |
| **Logging Tampering** | Intento de deshabilitar CloudTrail (StopLogging / DeleteTrail) | TA0005 | CRITICAL |
| **GuardDuty Findings** | Cualquier hallazgo de GuardDuty (UnauthorizedAccess, CredentialAccess, Discovery, Exfiltration) | Variable | Variable |

---

## 🚦 API Endpoints principales

| Método | Ruta | Descripción |
|--------|------|-------------|
| `GET` | `/api/v1/incidents` | Lista todos los incidentes/tickets |
| `GET` | `/api/v1/incidents/:id` | Detalle de un incidente específico |
| `PATCH` | `/api/v1/incidents/:id/status` | Actualiza estado (OPEN / IN_PROGRESS / CLOSED) |
| `GET` | `/api/v1/incidents/:id/timeline` | Línea de tiempo de un incidente |
| `GET` | `/api/v1/incidents/:id/evidence` | Evidencias vinculadas |
| `POST` | `/api/v1/events/ingest` | **Recibe eventos de la Lambda** |
| `GET` | `/api/v1/events` | Lista eventos AWS procesados |
| `GET` | `/api/v1/rules` | Lista reglas de correlación |
| `POST` | `/api/v1/rules` | Crea/actualiza una regla |
| `PATCH` | `/api/v1/rules/:id/toggle` | Activa/desactiva una regla |
| `POST` | `/api/v1/simulate` | Dispara simulación de ataque |
| `GET` | `/api/docs` | Documentación Swagger interactiva |
| `WS` | `/ws/soc` | WebSocket para alertas en tiempo real |

---

## 🛠️ Tech Stack

| Capa | Tecnología | Rol |
|------|-----------|-----|
| **Backend** | C++20 + [Drogon](https://github.com/drogonframework/drogon) | Servidor HTTP/WebSocket de alto rendimiento |
| **Base de datos** | SQLite + [sqlite-orm](https://github.com/fnc12/sqlite_orm) | Persistencia local sin servidor de BD |
| **Logging** | [spdlog](https://github.com/gabime/spdlog) | Logs estructurados con nivel configurable |
| **JSON** | [nlohmann-json](https://github.com/nlohmann/json) | Parseo y serialización de eventos |
| **Tests** | [Catch2](https://github.com/catchorg/Catch2) | Tests unitarios del motor de correlación |
| **Build** | CMake + Ninja + vcpkg | Compilación reproducible con dependencias fijadas |
| **Frontend** | HTML + CSS + JavaScript puro | Dashboard SPA sin frameworks, tema cyberpunk |
| **Forwarder** | AWS Lambda (Python 3.12) | Normaliza y reenvía eventos de CloudTrail/GuardDuty |
| **Infraestructura** | Terraform + AWS ECS Fargate | Contenedor serverless, sin gestión de EC2 |
| **CI/CD** | Docker multi-stage | Imagen lista para producción (~150MB) |

---

## ⚡ Inicio rápido (local con Docker)

```bash
# 1. Clona el repositorio
git clone https://github.com/sgsalascarloscd-create/ticketing-system-aws.git
cd ticketing-system-aws

# 2. Copia y configura las variables de entorno
cp .env.example .env
# Edita .env: cambia WEBHOOK_SECRET por un valor seguro

# 3. Levanta el sistema completo
docker compose up --build

# 4. Abre el dashboard en tu navegador
# Backend API:  http://localhost:8080/api/v1/incidents
# Swagger docs: http://localhost:8080/api/docs
# Frontend:     Abre frontend/index.html directamente en el navegador
#               y apunta el servidor a http://localhost:8080
```

### Prueba el simulador de ataques

```bash
# Simular el ataque Capital One completo
curl -X POST http://localhost:8080/api/v1/simulate \
  -H "Content-Type: application/json" \
  -d '{"scenario": "capital_one"}'

# Simular backdoor IAM
curl -X POST http://localhost:8080/api/v1/simulate \
  -H "Content-Type: application/json" \
  -d '{"scenario": "iam_backdoor"}'
```

---

## ☁️ Despliegue en AWS

Consulta la guía completa paso a paso en **[DEPLOY.md](DEPLOY.md)**.

Resumen del proceso:
1. Configura AWS CLI con tus credenciales
2. Copia `.env.example` → `.env` y genera un `WEBHOOK_SECRET` seguro
3. Inicializa Terraform y crea el repositorio ECR
4. Construye y sube la imagen Docker a ECR
5. `terraform apply` — despliega VPC, ECS, Lambda, EventBridge, S3 frontend (~10 min)
6. Sube `frontend/index.html` al bucket S3
7. Obtén la URL del ALB → ábrete en el navegador

---

## 🔐 Seguridad del sistema

- **HMAC-SHA256**: Cada evento enviado por Lambda lleva firma criptográfica. El backend la verifica antes de procesar. Impide que cualquier fuente externa inyecte eventos falsos.
- **Credenciales nunca en código**: Todo via variables de entorno (`.env` está en `.gitignore`)
- **Terraform state**: Nunca se sube (excluido por `.gitignore`)
- **Non-root container**: La imagen Docker corre como usuario sin privilegios

---

## 📖 Relacionado

- [cyber-project-01](https://github.com/Aireck2/cyber-project-01) — Laboratorio de ataque SSRF estilo Capital One que este SOC está diseñado para detectar
- [MITRE ATT&CK](https://attack.mitre.org/) — Framework de tácticas y técnicas de ataque
- [AWS CloudTrail](https://aws.amazon.com/cloudtrail/) — Servicio de auditoría de API calls en AWS
- [AWS GuardDuty](https://aws.amazon.com/guardduty/) — Detección de amenazas gestionada por AWS

---

## 📄 Licencia

MIT License — ver [LICENSE](LICENSE) para detalles.
