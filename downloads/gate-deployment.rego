# Build gate for the Kubernetes manifests of a Java workload. Run it with:
#
#   conftest test --policy gate-deployment.rego k8s/
#
# Gate the manifests that will be applied: for Helm or Kustomize, render
# first and pipe the output in ("kustomize build . | conftest test -").
# Containers that aren't JVMs are excused by name, in an annotation on
# the workload:  java-gate/skip-containers: "istio-proxy,log-shipper"
package main

import rego.v1

jvm_option_vars := {
	"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS",
	"JAVA_OPTS", "JAVA_OPTS_APPEND", "JAVA_OPTIONS", "JAVA_ARGS",
}

# A fixed heap ignores the container limit, so VPA can't size the pod.
fixed_heap_flags := {"-Xmx", "-Xms", "-XX:MaxHeapSize", "-XX:MaxRAM="}

pod_spec := input.spec.template.spec if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job"}
}

pod_spec := input.spec.jobTemplate.spec.template.spec if {
	input.kind == "CronJob"
}

pod_spec := input.spec if input.kind == "Pod"

skipped := {trim_space(n) |
	some n in split(
		input.metadata.annotations["java-gate/skip-containers"], ",",
	)
}

containers contains c if {
	some c in pod_spec.containers
	not c.name in skipped
}

# Everything the JVM will be started with: literal env values that carry
# JVM options, plus command and args.
jvm_text(c) := concat(" ", array.concat(
	[e.value | some e in c.env; e.name in jvm_option_vars; e.value],
	array.concat(object.get(c, "command", []), object.get(c, "args", [])),
))

# True when the JVM options come from a ConfigMap or Secret, which this
# gate can't read; the flag checks are skipped for that container.
opaque_options(c) if {
	some e in c.env
	e.name in jvm_option_vars
	e.valueFrom
}

opaque_options(c) if count(object.get(c, "envFrom", [])) > 0

where(c) := sprintf("%s/%s container %s", [
	input.kind, input.metadata.name, c.name,
])

deny contains msg if {
	some c in containers
	some kind in ["requests", "limits"]
	not c.resources[kind].memory
	msg := sprintf(concat(" ", [
		"%s has no memory %s.",
		"The JVM sizes its heap from the memory limit, and the",
		"scheduler and VPA work from the request: set both.",
	]), [where(c), kind])
}

deny contains msg if {
	some c in containers
	not c.resources.requests.cpu
	msg := sprintf(concat(" ", [
		"%s has no CPU request.",
		"Without one the pod gets no guaranteed CPU and VPA has",
		"nothing to compare its recommendation against.",
	]), [where(c)])
}

deny contains msg if {
	some c in containers
	not opaque_options(c)
	not contains(jvm_text(c), "-XX:MaxRAMPercentage=")
	msg := sprintf(concat(" ", [
		"%s does not set -XX:MaxRAMPercentage.",
		"Add it to JAVA_TOOL_OPTIONS in env (75.0 is a sound default)",
		"so the heap follows the container limit.",
	]), [where(c)])
}

deny contains msg if {
	some c in containers
	some flag in fixed_heap_flags
	some word in split(jvm_text(c), " ")
	startswith(word, flag)
	msg := sprintf(concat(" ", [
		"%s fixes the heap with %s.",
		"A fixed heap ignores the container limit and overrides",
		"MaxRAMPercentage: remove it.",
	]), [where(c), word])
}

deny contains msg if {
	some c in containers
	pct := max_ram_percentage(c)
	pct > 85
	msg := sprintf(concat(" ", [
		"%s sets MaxRAMPercentage=%v.",
		"That leaves under 15%% of the limit for metaspace, threads,",
		"code cache and agents, and ends in an OOMKill: use 75 or less.",
	]), [where(c), pct])
}

warn contains msg if {
	some c in containers
	req := units.parse_bytes(c.resources.requests.memory)
	lim := units.parse_bytes(c.resources.limits.memory)
	req != lim
	msg := sprintf(concat(" ", [
		"%s requests %s of memory with a limit of %s.",
		"Memory isn't compressible: a pod that grows past its request",
		"is first in line when the node fills. Keep them equal.",
	]), [where(c), c.resources.requests.memory, c.resources.limits.memory])
}

warn contains msg if {
	some c in containers
	not opaque_options(c)
	not contains(jvm_text(c), "-XX:+ExitOnOutOfMemoryError")
	not contains(jvm_text(c), "-XX:+CrashOnOutOfMemoryError")
	msg := sprintf(concat(" ", [
		"%s does not set -XX:+ExitOnOutOfMemoryError.",
		"A JVM that survives an OutOfMemoryError is usually hung;",
		"exiting turns it into a restart the kubelet can see.",
	]), [where(c)])
}

warn contains msg if {
	some c in containers
	not memory_resize_policy(c)
	msg := sprintf(concat(" ", [
		"%s has no resizePolicy for memory.",
		"The default, NotRequired, lets an in-place resize raise the",
		"limit without growing the heap; choose RestartContainer or",
		"NotRequired on purpose.",
	]), [where(c)])
}

warn contains msg if {
	some c in containers
	small(c)
	msg := sprintf(concat(" ", [
		"%s is limited to under 2 CPUs or under 1792Mi of memory.",
		"Below either line the JVM picks the single-threaded Serial",
		"collector at startup; set -XX:+UseG1GC or raise the limit if",
		"pause times matter.",
	]), [where(c)])
}

max_ram_percentage(c) := to_number(m[0][1]) if {
	m := regex.find_all_string_submatch_n(
		`-XX:MaxRAMPercentage=([0-9.]+)`, jvm_text(c), 1,
	)
	count(m) > 0
}

memory_resize_policy(c) if {
	some p in c.resizePolicy
	p.resourceName == "memory"
}

small(c) if units.parse(c.resources.limits.cpu) < 2

small(c) if {
	units.parse_bytes(c.resources.limits.memory) < 1792 * 1024 * 1024
}
