# 🚀 Guía de Despliegue en AWS

Sigue estos pasos **en orden** para levantar el sistema completo en tu cuenta de AWS.

---

## Pre-requisitos

Instala estas herramientas en tu máquina antes de comenzar:

| Herramienta | Versión mínima | Instalación |
|---|---|---|
| [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/install-cliv2.html) | v2 | `aws --version` |
| [Docker Desktop](https://www.docker.com/products/docker-desktop/) | 24+ | `docker --version` |
| [Terraform](https://developer.hashicorp.com/terraform/install) | >= 1.5 | `terraform --version` |

---

## Paso 1 — Configura tus credenciales AWS

```bash
aws configure
```

Ingresa:
- **AWS Access Key ID** — de tu cuenta AWS
- **AWS Secret Access Key** — de tu cuenta AWS
- **Default region** — `us-east-1` (o la que uses)
- **Default output format** — `json`

Verifica que funciona:
```bash
aws sts get-caller-identity
```

---

## Paso 2 — Configura las variables de entorno locales

```bash
# Copia el archivo de ejemplo
cp .env.example .env
```

Edita `.env` y cambia `CHANGE_ME_USE_A_STRONG_SECRET_HERE` por un secreto real:

```bash
# Genera un secreto seguro (corre esto en tu terminal)
openssl rand -hex 32
```

Copia el resultado y pégalo como valor de `WEBHOOK_SECRET` en `.env`.

---

## Paso 3 — Crea el repositorio ECR y sube la imagen Docker

```bash
# 3a. Ve al directorio del proyecto
cd incident-backend   # o el nombre de tu carpeta

# 3b. Inicializa Terraform (solo la primera vez)
cd terraform
terraform init

# 3c. Crea SOLO el repositorio ECR (necesitas la URL antes de subir la imagen)
terraform apply -target=aws_ecr_repository.app -auto-approve

# 3d. Obtén la URL del ECR
ECR_URL=$(terraform output -raw ecr_repository_url)
echo "ECR URL: $ECR_URL"

# 3e. Vuelve a la raíz del proyecto
cd ..
```

---

## Paso 4 — Construye y sube la imagen Docker a ECR

```bash
# 4a. Autentícate en ECR
aws ecr get-login-password --region us-east-1 | \
  docker login --username AWS --password-stdin $ECR_URL

# 4b. Construye la imagen
docker build -t incident-backend:latest .

# 4c. Etiqueta y sube
docker tag incident-backend:latest $ECR_URL:latest
docker push $ECR_URL:latest

echo "✅ Imagen subida exitosamente"
```

---

## Paso 5 — Despliega toda la infraestructura con Terraform

```bash
cd terraform

# 5a. Copia el archivo de variables
cp terraform.tfvars.example terraform.tfvars

# 5b. Edita terraform.tfvars si necesitas cambiar región u opciones
#     (los valores por defecto funcionan para us-east-1)

# 5c. Revisa el plan antes de aplicar
terraform plan

# 5d. Aplica (tardará ~5-10 minutos)
terraform apply
```

Cuando termine verás algo así:
```
Apply complete! Resources: 25 added.

Outputs:
  alb_dns_name    = "incident-backend-dev-alb-123456789.us-east-1.elb.amazonaws.com"
  frontend_url    = "http://incident-backend-dev-frontend.s3-website-us-east-1.amazonaws.com"
  lambda_function = "incident-backend-dev-cloudtrail-forwarder"
```

---

## Paso 6 — Sube el frontend a S3

```bash
# 6a. Obtén el nombre del bucket
BUCKET=$(cd terraform && terraform output -raw frontend_bucket_name)

# 6b. Sube el archivo
aws s3 cp frontend/index.html s3://$BUCKET/index.html \
  --content-type "text/html"

echo "✅ Frontend disponible en:"
cd terraform && terraform output frontend_url
```

---

## Paso 7 — Configura el WEBHOOK_SECRET en el Lambda

El Lambda necesita el mismo secreto que el backend:

```bash
# Obtén el nombre de la función Lambda
LAMBDA_NAME=$(cd terraform && terraform output -raw lambda_function)

# Lee tu WEBHOOK_SECRET del .env
WEBHOOK_SECRET=$(grep WEBHOOK_SECRET .env | cut -d'=' -f2)

# Actualiza la variable de entorno en Lambda
aws lambda update-function-configuration \
  --function-name $LAMBDA_NAME \
  --environment "Variables={WEBHOOK_SECRET=$WEBHOOK_SECRET}"

echo "✅ Lambda configurado"
```

---

## Paso 8 — Verifica que todo funciona

```bash
# Obtén la URL del backend
ALB_URL=$(cd terraform && terraform output -raw alb_dns_name)

# Prueba el endpoint de incidentes
curl http://$ALB_URL/api/v1/incidents

# Prueba el healthcheck
curl http://$ALB_URL/api/v1/incidents | python3 -m json.tool
```

Abre el frontend en el navegador:
```bash
FRONTEND_URL=$(cd terraform && terraform output -raw frontend_url)
echo "Abre: $FRONTEND_URL"
```

---

## 🧪 Prueba la detección de ataques (sin el repo del ataque)

El sistema incluye un simulador interno. Desde el frontend, ve al tab **"Simulator"** y pulsa el botón **"Capital One Attack"**. Deberías ver cómo se genera un incidente CRITICAL en tiempo real.

O via API directamente:
```bash
curl -X POST http://$ALB_URL/api/v1/simulate \
  -H "Content-Type: application/json" \
  -d '{"scenario": "capital_one"}'
```

---

## 🗑️ Limpiar recursos (para no generar costos)

```bash
cd terraform
terraform destroy
```

---

## ❓ Problemas comunes

| Error | Solución |
|---|---|
| `No space left on device` en Docker | Corre `docker system prune -a` |
| `Error: timeout waiting for ECS service` | La imagen es pesada, espera 10 min más y reintenta |
| Frontend muestra "Server Offline" | Espera 2-3 min para que el ECS task arranque completamente |
| Lambda no reenvía eventos | Verifica que `WEBHOOK_SECRET` sea igual en `.env` y en la función Lambda |
