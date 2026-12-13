# Measurement tools

Small standalone programs behind measurements recorded in [docs/roadmap.md](../../docs/roadmap.md). They read the JARs a cryptid run analyzed with [ASM](https://asm.ow2.io/), independently of cryptid's own analysis, which makes them a check from outside. They're not part of the build, and nothing depends on them.

Their results are approximate: each was written for one question, and its header says what it simplifies. Use them to size a question before deciding it, not as facts to report.

| Tool | Measures | Roadmap entry |
| --- | --- | --- |
| [CrossStatic.java](CrossStatic.java) | static fields of another JAR of the run flowing into crypto API calls | value model task 7 |
| [Overrides.java](Overrides.java) | crypto engine objects passed to methods that subclasses override with calls on them | detection backlog, *Overriding dispatch in the object graph* |
| [list-jars.py](list-jars.py) | the JARs a run analyzed, the input of the tools | |

## Running

1. Run cryptid on a benchmark with a fresh `--work-dir`, e.g. `java -jar target/cryptid.jar src/test/resources/keycloak-26.8.2.zip.cdx.json -o keycloak.json --work-dir /tmp/kw`.
2. List its JARs: `tools/measure/list-jars.py src/test/resources/keycloak-26.8.2.zip.cdx.json /tmp/kw > /tmp/keycloak.jars`.
3. Run a tool with ASM's `asm`, `asm-tree` and `asm-analysis` on the classpath. Any recent 9.x reads today's class files; the measurements were taken with 9.8. The build itself only brings `asm`, so fetch the others once, e.g. `mvn dependency:get -Dartifact=org.ow2.asm:asm-analysis:9.10.1` (which brings `asm-tree` too):

```shell
A=~/.m2/repository/org/ow2/asm V=9.10.1
java -cp $A/asm/$V/asm-$V.jar:$A/asm-tree/$V/asm-tree-$V.jar:$A/asm-analysis/$V/asm-analysis-$V.jar \
    tools/measure/CrossStatic.java /tmp/keycloak.jars > cross.tsv
```

Each prints one line per finding to standard output and totals to standard error.

## Not here

Other measurements in the roadmap were taken with temporary dumps inside cryptid (`RuntimeDump`, `FieldDump`, `VariantDump`, `OpenDump`, `MarkDump`), removed once their question was decided, and with tools that read those dumps' output (what produced an unknown value, what widened a value, where calls dispatch). Those tools can't run without the dumps, so they aren't kept; the roadmap entries describe how each measurement was taken.
