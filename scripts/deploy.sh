#!/usr/bin/env bash
# Build the image, push it to ECR and roll the ECS service. Run after `terraform apply`.
# Needs: aws cli (logged in), docker, terraform.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tf() { terraform -chdir="$root/infra/terraform" output -raw "$1"; }

repo="$(tf ecr_repository_url)"
region="$(tf region)"
cluster="$(tf ecs_cluster_name)"
service="$(tf ecs_service_name)"
tag="${1:-latest}"

aws ecr get-login-password --region "$region" | docker login --username AWS --password-stdin "${repo%%/*}"
docker build --platform linux/amd64 -t "$repo:$tag" "$root"
docker push "$repo:$tag"

aws ecs update-service --region "$region" --cluster "$cluster" --service "$service" --force-new-deployment >/dev/null
echo "Waiting for the service to become stable..."
aws ecs wait services-stable --region "$region" --cluster "$cluster" --services "$service"
echo "Deployed: $(tf service_url)"
