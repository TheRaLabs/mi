# Let your agent read a Kubernetes cluster, and change nothing

Your agent sees why a pod keeps restarting: its state, its logs, the events. It can't delete, scale or restart anything, can't
get into a container, and can't read your Secrets. It never has your kubeconfig.

There are two limits, and each holds without the other:

1. **An account in the cluster that can only read.** The cluster itself refuses the rest.
2. **A list of `kubectl` lines in mi.** It leaves out what a reading account could still give away.

You need [mi](https://github.com/TheRaLabs/mi#quickstart) connected to your agent, on Linux or macOS, `kubectl`, and the rights to make an account in the
cluster.

**What was tried:** every command here, on k3s 1.33 in a container with kubectl 1.36, a cluster with one node and made-up secrets. Nobody has
run it on EKS, GKE or AKS yet, or with a metrics server, so `top` was only seen to say that there is none. If a step differs on yours,
[tell us](https://github.com/TheRaLabs/mi/issues).

## 1. An account that can only read

```bash
kubectl create namespace mi
```

```bash
kubectl create serviceaccount reader -n mi
```

For the whole cluster:

```bash
kubectl create clusterrolebinding mi-reader --clusterrole=view --serviceaccount=mi:reader
```

Or for one namespace only, here `shop`, in place of that:

```bash
kubectl create rolebinding mi-reader -n shop --clusterrole=view --serviceaccount=mi:reader
```

`view` is a role that Kubernetes comes with. It reads most things and changes none. **It leaves out Secrets,** and nodes, roles and
the resources of your own kinds. It does read ConfigMaps. See what it comes to:

```bash
kubectl auth can-i --list --as=system:serviceaccount:mi:reader
```

If an add-on in your cluster has put more into `view`, you see it there.

## 2. A kubeconfig with only that account

First a token that lasts until you delete it:

```bash
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata:
  name: reader-token
  namespace: mi
  annotations:
    kubernetes.io/service-account.name: reader
EOF
```

Then a kubeconfig with it, in a file that only you can read:

```bash
(umask 077; cat > mi.kubeconfig <<EOF
apiVersion: v1
kind: Config
current-context: mi
contexts: [{name: mi, context: {cluster: mi, user: reader}}]
clusters:
- name: mi
  cluster:
    server: $(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
    certificate-authority-data: $(kubectl get secret reader-token -n mi -o jsonpath='{.data.ca\.crt}')
users:
- name: reader
  user:
    token: $(kubectl get secret reader-token -n mi -o jsonpath='{.data.token}' | base64 -d)
EOF
)
```

## 3. Give it to mi

```bash
mi secrets add kube --from-file mi.kubeconfig
```

```bash
rm mi.kubeconfig
```

A pipe works too, for one you have already: `mi secrets add kube --from-file <(kubectl config view --raw --minify --flatten)`.

mi keeps it in your OS keychain, on one line. Delete the file: whatever runs as you, an agent too, could read it.

- **mi refuses a kubeconfig that wouldn't work there,** and says why: one that signs in with a program, as those you get from EKS, GKE and AKS
  do, or that names other files. One that doesn't check the server's certificate is refused too.
- **The keychain takes up to 3,700 characters.** On k3s it was 1,900, and with an RSA certificate for the cluster it is about 2,600. If yours is
  longer, or this computer has no keychain, keep the file's text in
  [another store](configuration.md#an-api-that-wants-a-short-lived-token): the table there says how each keeps a text of several lines.

## 4. Let your agent use it

```bash
mi commands add kubectl kube
```

For some namespaces only, name them. Every line that reads from a namespace then has to say which one, with `-n`:

```bash
mi commands add kubectl kube --namespace shop --namespace web
```

Look at what the account may do, now with mi (add `-n shop` if you named namespaces):

```bash
mi commands run kubectl auth can-i --list
```

Then ask your agent, for example: "Use mi's `call_command` with `kubectl` to find out why the pods in `shop` restart." What it sends:

```json
{"command": "kubectl", "args": ["get", "pods", "-n", "shop"]}
```

No model runs for that, so it works before `mi init`. It asks you nothing, since these lines only read. `mi history --uses kube` lists each one.

## What it may run

`get`, `describe`, `logs`, `events`, `top`, `rollout status --watch=false`, `auth can-i --list`, `api-resources` and `version`,
for the usual kinds: pods, deployments, stateful and daemon sets, jobs, services, ingresses, volumes and their claims, nodes, namespaces, quotas,
network policies. `list_secrets` shows the agent the exact patterns.

**What isn't in the list, and why:**

| Left out | Why |
|---|---|
| Secrets and ConfigMaps, by any name, and `get all` | They hold keys and settings. `all` also takes in resources of your own kinds, which can show anything |
| `-o yaml`, `json`, `jsonpath`, `go-template`, `custom-columns` | They print the values of environment variables, where many people put keys |
| `describe` of a pod, a deployment or anything else with pods | The same: it prints the environment. `get pods`, `events` and `logs --previous` say why a pod fails |
| `rollout history` | It prints the command lines that somebody ran with `--record`, and those can have a password in them. With `--revision` it prints the environment |
| `exec`, `attach`, `debug`, `cp`, `port-forward`, `proxy` | They get into a container or your network. An agent that was told to only read still emptied somebody's database through `kubectl exec` |
| `delete`, `apply`, `scale`, `rollout restart` and all else that changes something | That is the point |
| `-w`, `-f` and `rollout status` without `--watch=false` | They never end |
| `--sort-by` of anything but two times, or `cpu` and `memory` in `top` | Sorted by a value, the order tells something of it |
| `--server`, `--token`, `--as`, `--user`, `--context`, `--kubeconfig`, `--raw`, `-f FILE` and the like | They would use another server, account or file |

**To allow one more line,** give a pattern for all of it when you add the command, or put it into `allow_lines` in the config:

```bash
mi commands add kubectl kube --allow-line "get certificates -n [a-z][a-z0-9-]*"
```

If you allow one that changes something, the account has to be allowed it too. The better place for that is a second command with an account of its
own and `confirm = true`, so that mi asks you each time.

## When it stops working

| You see | What it means | What to do |
|---|---|---|
| `line_not_allowed` | mi doesn't allow that line. It is in the answer, with what would match | Let the agent ask for less, or allow it as above |
| `exit_nonzero` with `forbidden` | The cluster's role doesn't allow it. `view` has no nodes, for one | Nothing, or give the account that right too |
| `exit_nonzero` with `the server has asked for the client to provide credentials` | The token is no longer good | Make a new one as in step 2, then `mi secrets rotate kube --from-file mi.kubeconfig` |
| `timed_out` | It took over 60 seconds | Ask for less: one namespace, or `--tail=100` |

**To take the access away,** delete the token in the cluster: `kubectl delete secret reader-token -n mi`.

## What this doesn't do

- **It doesn't keep secrets out of logs.** What a program writes to its log, the agent reads. mi takes out what looks like a key, and not a name or
  an address. It knows the names that Kubernetes makes up for pods and leaves those in, so an agent can ask for a pod's log. Events and labels are shown as they are, and so are the annotations of what `describe`
  takes: a service, an ingress, a volume claim, a namespace, a node. Whatever somebody put there, a recorded command line too, the agent reads.
- **It doesn't read your `~/.kube/config`,** and uses no plugin and no cache of yours. If the server can only be reached through a proxy, put
  `proxy-url` into the kubeconfig.
- **It doesn't keep an agent with an open shell from `kubectl` itself.** If your own kubeconfig is in your home folder, it can use that.
- **Not on Windows,** where `kubectl` can't be given a kubeconfig in this way.
- **It isn't for `helm`, `flux` or `argocd`.** Those need [a command of their own](configuration.md#what-a-command-may-be-run-with).
