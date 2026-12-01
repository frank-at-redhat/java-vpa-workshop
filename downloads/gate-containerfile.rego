# Build gate for a Java Containerfile. Run it with:
#
#   conftest test --parser dockerfile \
#     --policy gate-containerfile.rego Containerfile
#
# The rule behind this gate: an image carries the application, not its
# sizing. Heap flags baked into an image can't follow the container limit,
# the platform team can't see them, and they are silently replaced when an
# Operator (the OpenTelemetry one, for example) sets JAVA_TOOL_OPTIONS.
package main

import rego.v1

# Variables a JVM, or a JVM launcher script, reads its flags from.
jvm_option_vars := {
	"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS",
	"JAVA_OPTS", "JAVA_OPTS_APPEND", "JAVA_OPTIONS", "JAVA_ARGS",
	"JAVA_MAX_MEM_RATIO", "JAVA_INITIAL_MEM_RATIO",
}

# Flags that size or instrument the JVM. They belong in the pod spec.
sizing_flags := {
	"-Xmx", "-Xms", "-Xmn", "-Xss", "-XX:MaxRAM", "-XX:InitialRAM",
	"-XX:MinRAM", "-XX:MaxHeapSize", "-XX:InitialHeapSize",
	"-XX:MaxMetaspaceSize", "-XX:ActiveProcessorCount", "-javaagent",
}

# Only the last stage becomes the image; build stages set what they like.
final_stage := max({i.Stage | some i in input})

final contains i if {
	some i in input
	i.Stage == final_stage
}

# How the container starts: ENTRYPOINT and CMD of the final stage.
start contains i if {
	some i in final
	i.Cmd in {"entrypoint", "cmd"}
}

# ENV arrives as [name, value, "=", name, value, "=", ...].
env_pairs contains [name, value] if {
	some i in final
	i.Cmd == "env"
	some n, name in i.Value
	n % 3 == 0
	value := i.Value[n + 1]
}

# The sizing flags found in a line of text.
flags_in(line) := {f |
	some f in sizing_flags
	some word in split(replace(line, "\"", " "), " ")
	startswith(word, f)
}

deny contains msg if {
	some [name, value] in env_pairs
	name in jvm_option_vars
	msg := sprintf(concat(" ", [
		"ENV %s=%s sets JVM options in the image.",
		"Move them to env in the Deployment, where they can follow",
		"the container limit and the platform can see and merge them.",
	]), [name, value])
}

deny contains msg if {
	some i in start
	found := flags_in(concat(" ", i.Value))
	count(found) > 0
	msg := sprintf(concat(" ", [
		"%s hard-codes %s.",
		"Start the JVM with no sizing flags and set",
		"-XX:MaxRAMPercentage through JAVA_TOOL_OPTIONS in the",
		"Deployment.",
	]), [upper(i.Cmd), concat(", ", sort(found))])
}

deny contains msg if {
	some i in start
	not i.JSON
	line := concat(" ", i.Value)
	regex.match(`(^|[\s/])java(\s|$)`, line)
	not startswith(line, "exec ")
	msg := sprintf(concat(" ", [
		"%s is in shell form, so a shell is PID 1 and the JVM never",
		"receives SIGTERM: every rollout, eviction and VPA restart",
		"waits out the grace period and ends in SIGKILL.",
		"Use the exec form: [\"java\", \"-jar\", \"app.jar\"].",
	]), [upper(i.Cmd)])
}

warn contains msg if {
	some i in final
	i.Cmd == "from"
	image := i.Value[0]
	unpinned(image)
	msg := sprintf(concat(" ", [
		"FROM %s is not pinned to a version.",
		"A new JDK under the same tag can change the default collector",
		"and heap sizing; pin a version tag or a digest.",
	]), [image])
}

warn contains msg if {
	some i in final
	i.Cmd == "from"
	image := i.Value[0]
	regex.match(`(openjdk|jdk|jre|temurin|corretto)[-:]?(1\.)?(8|11)\b`, image)
	msg := sprintf(concat(" ", [
		"FROM %s is a JDK 8 or 11 image.",
		"Container and cgroup v2 awareness depend on the update level",
		"there; use JDK 17 or later, where they are reliable.",
	]), [image])
}

unpinned(image) if endswith(image, ":latest")

unpinned(image) if {
	not contains(image, "@sha256:")
	parts := split(image, "/")
	not contains(parts[count(parts) - 1], ":")
}
