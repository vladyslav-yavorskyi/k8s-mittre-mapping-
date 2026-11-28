terraform {
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "2.7.1"
    }
  }
}

locals {
  kubeconfig_path   = pathexpand("~/.kube/config")
  create_namespace  = var.config.kubernetes.namespace == ""
  generated_ns_name = format("stratus-red-team-cjp-%s", random_string.suffix.result)
  namespace         = local.create_namespace ? local.generated_ns_name : var.config.kubernetes.namespace
}

provider "kubernetes" {
  config_path = fileexists(local.kubeconfig_path) ? local.kubeconfig_path : null
}

resource "random_string" "suffix" {
  length    = 4
  min_lower = 4
}

resource "kubernetes_namespace" "namespace" {
  count = local.create_namespace ? 1 : 0
  metadata {
    name = local.generated_ns_name
    labels = {
      "datadoghq.com/stratus-red-team"                = true
      "datadoghq.com/stratus-red-team-correlation-id" = var.correlation.id
      "datadoghq.com/stratus-red-team-stage"          = "warmup"
    }
  }
}

# Nadmiarowe uprawnienia SA default (create cronjobs) dla kroku T1053.007.
resource "kubernetes_role" "miner_role" {
  metadata {
    name      = "stratus-miner-role"
    namespace = local.namespace
  }
  rule {
    api_groups = ["batch"]
    resources  = ["cronjobs"]
    verbs      = ["create", "delete", "get", "list"]
  }
  depends_on = [kubernetes_namespace.namespace]
}

resource "kubernetes_role_binding" "miner_binding" {
  metadata {
    name      = "stratus-miner-binding"
    namespace = local.namespace
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "Role"
    name      = kubernetes_role.miner_role.metadata[0].name
  }
  subject {
    kind      = "ServiceAccount"
    name      = "default"
    namespace = local.namespace
  }
  depends_on = [kubernetes_namespace.namespace]
}

# Atrapa puli wydobywczej dla kroku T1496.
resource "kubernetes_deployment" "mining_pool_sim" {
  metadata {
    name      = "mining-pool-sim"
    namespace = local.namespace
    labels = {
      "datadoghq.com/stratus-red-team"                = true
      "datadoghq.com/stratus-red-team-correlation-id" = var.correlation.id
      "datadoghq.com/stratus-red-team-stage"          = "warmup"
    }
  }
  spec {
    replicas = 1
    selector { match_labels = { app = "mining-pool-sim" } }
    template {
      metadata { labels = { app = "mining-pool-sim" } }
      spec {
        container {
          name    = "listener"
          image   = "alpine:3.20"
          command = ["sh", "-c"]
          args    = ["apk add --no-cache socat >/dev/null 2>&1 && socat TCP-LISTEN:3333,fork,reuseaddr SYSTEM:'cat'"]
        }
      }
    }
  }
  depends_on = [kubernetes_namespace.namespace]
}

resource "kubernetes_service" "mining_pool_sim" {
  metadata {
    name      = "mining-pool-sim"
    namespace = local.namespace
  }
  spec {
    selector = { app = "mining-pool-sim" }
    port {
      port        = 3333
      target_port = 3333
    }
  }
  depends_on = [kubernetes_namespace.namespace]
}

output "namespace" {
  value = local.namespace
}

output "display" {
  value = format(
    "Namespace %s ready: default SA has cronjob RBAC; mining-pool-sim :3333 up",
    local.namespace
  )
}

