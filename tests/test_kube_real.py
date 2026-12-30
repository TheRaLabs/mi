"""`mi commands add kubectl` against a real cluster (docs/kubernetes.md): that what an agent may run works,
gives nothing away even with an admin's account, and that the cluster's own role refuses the rest.

    docker run -d --name mi-test-k3s --privileged -p 127.0.0.1::6443 rancher/k3s:v1.33.5-k3s1 server \\
        --disable traefik,metrics-server,servicelb --tls-san 127.0.0.1
    MI_TEST_KUBECONFIG=admin.yaml uv run pytest tests/test_kube_real.py

The kubeconfig is an admin's (/etc/rancher/k3s/k3s.yaml there, with the port that Docker gave). The tests
make two namespaces, an account and a kind of resource, and delete them. The image of the pod is busybox."""

import base64
import json
import os
import secrets
import subprocess
import time
import tomllib

import pytest

from fakes.servers import Keys, call, service
from mi_bot import kube

ADMIN = os.environ.get("MI_TEST_KUBECONFIG", "")
pytestmark = pytest.mark.skipif(not ADMIN, reason="MI_TEST_KUBECONFIG isn't set")
# Each is where a read could give it away
HIDDEN = {where: f"made-up-{where}-{secrets.token_hex(4)}" for where in ("secret", "configmap", "env", "annotation", "resource", "cause")}  # fmt: skip


def objects(shop: str, other: str) -> str:
    return f"""
apiVersion: v1
kind: Namespace
metadata: {{name: {shop}}}
---
apiVersion: v1
kind: Namespace
metadata: {{name: {other}}}
---
apiVersion: v1
kind: Secret
metadata: {{name: db, namespace: {shop}}}
stringData: {{password: {HIDDEN["secret"]}}}
---
apiVersion: v1
kind: ConfigMap
metadata: {{name: settings, namespace: {shop}}}
data: {{smtp: {HIDDEN["configmap"]}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: {shop}, annotations: {{note: {HIDDEN["annotation"]}, kubernetes.io/change-cause: "kubectl set env deploy/web PW={HIDDEN["cause"]}"}}}}
spec:
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
      - name: web
        image: busybox:1.36
        command: [sh, -c, "while true; do echo tick; sleep 1; done"]
        env:
        - {{name: GREETING, value: {HIDDEN["env"]}}}
        - {{name: DB_PASSWORD, valueFrom: {{secretKeyRef: {{name: db, key: password}}}}}}
---
apiVersion: v1
kind: Service
metadata: {{name: web, namespace: {shop}}}
spec: {{selector: {{app: web}}, ports: [{{port: 80}}]}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {{name: reader, namespace: {other}}}
---
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata: {{name: reader-token, namespace: {other}, annotations: {{kubernetes.io/service-account.name: reader}}}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {{name: {other}-reader}}
roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}}
subjects: [{{kind: ServiceAccount, name: reader, namespace: {other}}}]
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {{name: vaults.{other}.test}}
spec:
  group: {other}.test
  scope: Namespaced
  names: {{plural: vaults, singular: vault, kind: Vault, categories: [all]}}
  versions:
  - name: v1
    served: true
    storage: true
    schema: {{openAPIV3Schema: {{type: object, x-kubernetes-preserve-unknown-fields: true}}}}
    additionalPrinterColumns: [{{name: Key, type: string, jsonPath: .spec.key}}]
"""


class Cluster:
    def __init__(self, folder):
        self.folder, tag = folder, "".join(secrets.choice("abcdefgh") for _ in range(6))
        self.shop, self.other = f"mi-test-shop-{tag}", f"mi-test-other-{tag}"
        self.admin = kube.one_line(open(ADMIN).read(), ADMIN)
        (folder / "admin").write_text(self.admin)
        self.objects = objects(self.shop, self.other)
        self.kubectl("admin", "apply", "-f", "-", stdin=self.objects)
        self.kubectl(
            "admin",
            "wait",
            "--for=condition=established",
            f"crd/vaults.{self.other}.test",
            "--timeout=30s",
        )
        vault = {"apiVersion": f"{self.other}.test/v1", "kind": "Vault", "metadata": {"name": "v", "namespace": self.shop},
                 "spec": {"key": HIDDEN["resource"]}}  # fmt: skip
        self.kubectl("admin", "apply", "-f", "-", stdin=json.dumps(vault))
        self.kubectl("admin", "rollout", "status", "deploy/web", "-n", self.shop, "--timeout=120s")
        self.pod = (
            self.kubectl("admin", "get", "pods", "-n", self.shop, "-o", "name")
            .split("/")[1]
            .strip()
        )
        until = time.monotonic() + 30
        while not (
            token := self.kubectl(
                "admin",
                "get",
                "secret",
                "reader-token",
                "-n",
                self.other,
                "-o",
                "jsonpath={.data.token}",
            )
        ):
            assert time.monotonic() < until
            time.sleep(0.2)
        data = json.loads(self.admin)
        data["users"][0]["user"] = {"token": base64.b64decode(token).decode()}
        self.reader = json.dumps(data, separators=(",", ":"))
        (folder / "reader").write_text(self.reader)

    def kubectl(self, who: str, *args: str, stdin: str = "", fails: bool = False) -> str:
        """kubectl itself, with no mi before it, as the admin or as the agent's account."""
        done = subprocess.run([kube.kubectl(), "--kubeconfig", str(self.folder / who), *args], input=stdin, capture_output=True,
                              text=True, env={"PATH": "/usr/bin:/bin", "HOME": str(self.folder)})  # fmt: skip
        assert fails or done.returncode == 0, done.stderr
        return done.stdout + (done.stderr if fails else "")

    def mi(self, who: str = "reader", namespaces=(), more=()):
        name, block = kube.block("kube", list(namespaces), list(more))
        data = tomllib.loads(f'[secrets.kube]\nref = "keychain://mi/kube"\n{block}')
        return service(data, Keys(kube=getattr(self, who)))

    def close(self):
        self.kubectl("admin", "delete", "-f", "-", "--wait=false", stdin=self.objects, fails=True)


@pytest.fixture(scope="module")
def cluster(tmp_path_factory):
    made = None
    try:
        made = Cluster(tmp_path_factory.mktemp("kube"))
        yield made
    finally:
        if made:
            made.close()


def reads(c: Cluster) -> list[str]:
    n = f"-n {c.shop}"
    return [
        f"get pods {n}", f"get pods,deploy,rs,svc,ep,pvc,ing,hpa,netpol,quota,pdb,sts,ds,jobs,cj {n} -o wide", f"get pod/{c.pod} {n}",
        f"get pods -l app=web --show-labels {n}", f"get events {n} --sort-by=.lastTimestamp", "get pods -A --sort-by=.metadata.creationTimestamp",
        f"get deploy {n} -o name", "get ns", f"describe svc web {n}", f"describe svc,ep {n}".replace(",ep", ""), f"describe ns {c.shop}",
        f"logs {c.pod} {n} --tail=5 --timestamps", f"logs deploy/web {n} --since=5m --all-containers", f"events {n} --types=Normal",
        f"events {n} --for=pod/{c.pod}", f"rollout status deploy/web {n} --watch=false", "version",
        "api-resources --namespaced=true", f"auth can-i --list {n}",
    ]  # fmt: skip


def test_what_an_agent_may_run_works_with_an_account_that_only_reads(cluster):
    svc = cluster.mi()
    for line in reads(cluster):
        result = call(svc, *line.split(), command="kubectl")
        assert result["status"] == "ok", (line, result)
        assert "[REDACTED]" not in result["data"]["stdout"], (
            line,
            result,
        )  # no name was taken for a key
        assert not any(value in json.dumps(result) for value in HIDDEN.values()), line
    assert (
        "tick"
        in call(svc, "logs", cluster.pod, "-n", cluster.shop, command="kubectl")["data"]["stdout"]
    )


def test_with_an_admins_account_it_still_gives_nothing_away(cluster):
    """The lines alone, with no role to help them."""
    svc = cluster.mi("admin")
    for line in [
        *reads(cluster),
        "get nodes -o wide",
        "describe nodes",
        "get pv,sc",
        f"describe quota -n {cluster.shop}",
    ]:
        result = call(svc, *line.split(), command="kubectl")
        assert "error" not in result["data"], (line, result)
        assert not any(value in json.dumps(result) for value in HIDDEN.values()), line


def test_what_is_left_out_does_give_it_away(cluster):
    """Why each isn't in the list. If one of these stops being so, the list can be longer."""
    n = ("-n", cluster.shop)
    for args, where in ((("get", "deploy", "web", "-o", "yaml"), "env"), (("describe", "pod", cluster.pod), "env"),
                        (("describe", "deploy", "web"), "env"), (("describe", "rs"), "env"), (("rollout", "history", "deploy/web", "--revision=1"), "env"),
                        (("rollout", "history", "deploy/web"), "cause"), (("get", "all"), "resource"), (("describe", "cm", "settings"), "configmap"), (("get", "deploy", "web", "-L", "x", "-o", "json"), "annotation")):  # fmt: skip
        assert HIDDEN[where] in cluster.kubectl("admin", *args, *n), args


def test_the_role_refuses_what_a_wrong_line_would_let_through(cluster):
    svc = cluster.mi(more=[".*"])  # as if there were no lines at all
    n = ("-n", cluster.shop)
    for words in (("get", "secrets"), ("get", "secret", "db", "-o", "yaml"), ("get", "pod,secret"), ("get", "secrets.v1."), ("delete", "pod", cluster.pod),
                  ("exec", cluster.pod, "--", "env"), ("scale", "deploy/web", "--replicas=0"), ("rollout", "restart", "deploy/web"),
                  ("create", "token", "reader"), ("get", "vaults"), ("debug", cluster.pod, "--image=busybox"), ("get", "pods", "--as=system:admin")):  # fmt: skip
        result = call(svc, *words, *(n if "--" not in words else ()), command="kubectl") if "--" not in words else \
            call(svc, "exec", *n, cluster.pod, "--", "env", command="kubectl")  # fmt: skip
        assert result["data"]["error"] == "exit_nonzero", (words, result)
        assert (
            "forbidden" in result["data"]["stderr"].lower() or "cannot" in result["data"]["stderr"]
        ), (words, result)
        assert not any(value in json.dumps(result) for value in HIDDEN.values()), words
    assert "running" in cluster.kubectl("admin", "get", "pods", *n).lower()


def test_each_refuses_something_that_the_other_lets_through(cluster):
    svc = cluster.mi()
    assert (
        "forbidden" in call(svc, "get", "nodes", command="kubectl")["data"]["stderr"]
    )  # in the lines, not in `view`
    assert "settings" in cluster.kubectl(
        "reader", "get", "configmaps", "-n", cluster.shop
    )  # in `view`...
    result = call(
        svc, "get", "configmaps", "-n", cluster.shop, command="kubectl"
    )  # ...and not in the lines
    assert result["data"]["error"] == "line_not_allowed"


def test_only_the_namespaces_that_were_named(cluster):
    svc = cluster.mi(namespaces=[cluster.shop])
    assert (
        cluster.pod
        in call(svc, "get", "pods", "-n", cluster.shop, command="kubectl")["data"]["stdout"]
    )
    for words in (["get", "pods", "-A"], ["get", "pods"], ["get", "pods", "-n", cluster.other]):
        assert call(svc, *words, command="kubectl")["data"]["error"] == "line_not_allowed"


def test_a_command_that_waits_for_a_rollout_is_not_allowed_to(cluster):
    result = call(
        cluster.mi(), "rollout", "status", "deploy/web", "-n", cluster.shop, command="kubectl"
    )
    assert result["data"]["error"] == "line_not_allowed" and "--watch=false" in result["summary"]
