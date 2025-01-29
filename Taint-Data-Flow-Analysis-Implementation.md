This pages serves as notes documenting the taint data flow analysis and how it's implemented in Find Security Bugs.

# Intro

## General Info

The whole point of taint data flow analysis is to find a call path in a program that connects attacker-supplied data and sensitive places. Identify when an user-supplied dirty/tainted data hits vulnerable sink, in other words: when the shit hits the fan.

Here we don't discuss what is taint data flow analysis, what is a taint or what is a sink. Just in short - the analysis is trying to connect user input (taint) with dangerous application methods (sinks). When a tainted data hit a sink it means a problem - user input hits sensitive application method. So an attacker can trigger a vulnerability.

## Find Security Bugs' 2-layer taint data flow approach

The taint data flow approach in Find Security Bugs has 2 layers. 

1. Analyze the data flow inside an analyzed method and assign a "label" to each data flowing through the method. The "label" is `Taint` class with context information. If it's based on user input then assign a "dirty" flag - `State.TAINTED`, if it's safe to use (the data is a string constant) then assign `State.SAFE`, if it can't reason then assign `State.UNKNOWN` and note the source.

2. Analyze sinks inside the analyzed method. Once a method is analyzed with `TaintDataflow` instance the implementation brings manually curated list of sinks (every detector has different ones), iterate over calls in the method and analyze what/if a tainted data flows into the sinks in the method.

## Taint data flow execution

FindBugs (SpotBugs) gathers all analyzed class files ("application" + "referenced" from application classes) and builds an execution plan. There it runs Detectors in 2 passes for FindSecurityBugs detectors (AFAIK):
1. It first run `FirstPassDetector`s on the referenced classes (Find Security Bugs have no such detectors).
2. Then runs the rest of Detectors (all FindSecBugs Detectors) on the application classes.

Each Find Security Bugs Detector is called on each app class file sorted by methods reversed call order. The outer loop goes over files and inner loop over detectors. This is how a class got analyzed by each Detector.

Each of the special taint data flow detectors (not all detectors in Find Security Bugs are taint data flow based):
* The detector grabs the analyzed class and lists all methods in a reverse call order
* Then analyze each method:
  * It gets (runs) TaintDataflow analysis of this method (layer 1) 
  * Run layer 2 by going over the method bytecode instructions to find "invoke"s. If the method is invoking one of it's "sinks" then analyze the taint reaching the sink and report bug (or keep it for later use)

Why is reverse call order so important? Because this way it can first analyze the tree leaves - methods that don't depend on others. Once those methods are analyzed the implementation has already some hints derived when it comes to calling these methods.

## Analysis considerations and drawbacks


**CPU + Memory drawbacks**

Memory drawback: the whole process have to save the whole package of data in memory:
* There are taint configs and sink configs loaded during startup from TXT files
* There are derived new method configs during taint data flow
* There are derived sinks and their propagation saved in each detector run

CPU drawback: each analyzed class bytecode is processed several times, once during TaintDataflow and then every time with every Detector. Since TaintDataflow keeps only partial flow information (code block start+end facts) it has to execute partial data flow every time we ask for an instruction in a middle of a code block.

So the more files are analyzed the bigger memory consumption is and more CPU it takes. Hence it's discouraged to analyze everything at once unless you have a lot of CPU+Memory.

**Inter-procedural or intra-procedural**

Both taint analysis layers are trying to be inter-procedural - connecting multiple methods. To keep the state after each method intra-procedural analysis:
1. TaintDataflow analysis saves result of the method analysis. It derives how the method manipulates it's parameters (arguments) and what is the return taint and then stores it for later use in `TaintConfig`.
2. Sink Detectors are saving call site + parent method when unsafe taint hits their sink in local storage. This helps propagate the sink up in the CFG.

So the implementation is building the information bottom-up on both sides (1) TaintDataflow analysis is deriving how data is tainted through the CFG (2) and how sinks are called with data through CFG, until we analyze all methods. Then we can say when a sink is hit with a real user input or unused (despite having a vulnerability).

**Context sensitivity**

It's important to say that the implementation does NOT contain context-sensitive analysis because it analyzes each method only once, not for every call site. 

On the other hand the analysis gathers real class types of method invocation behind interface calls as well as null values and constants. It allows to manually configure specific Java types to be secure or immutable. This provides a bit of context and type-sensitivity for removing false-positives.

**General limitations**

There are other general limitations impacting the analysis results:
* There is context outside of reach: application classes that are analyzed are usually only a part of a bigger picture with frameworks and JDK behind. It's discouraged to analyze everything so the implementation must make "shortcuts" in forms of manual [taint configuration files](https://github.com/find-sec-bugs/find-sec-bugs/tree/master/findsecbugs-plugin/src/main/resources).
* The implementation doesn't analyze all possible ways how data can reach sinks: it's missing full context-sensitive analysis, evaluating all if-conditions (reachability) or building every possible heap to connect each field and variable with data on heap (points-to analysis). 
* There are heap storages that are "hidden" like object fields, Java collections, ThreadLocals and similar. Without context-sensitive analysis it doesn't know under which key a hashmap stores tainted value or what is a value of a deep nested object field.
* There are call graphs where the implementation is unable to connect the dots so it loses track of the taint before it can hit a sink. For example using Java reflection. Without proper string-solving analysis that would be done in FindBugs (SpotBugs) it's impossible to follow the track.
* There are call graphs where it over-connects the dots. For example having CFG reaching a list of classes implementing an interface. Having one of the implementation class vulnerable the implementation has to assume the whole list to be vulnerable because it doesn't know which class is picked from the list to continue CFG.

For such cases the analysis implementation use UNKNOWN taint for data and report also sinks that are "not called". This ensure all true-positives are found, but also many false-positives :) 


# Code Overview

FindSecBugs exports 2 main features to FindBugs (SpotBugs) related to the taint data flow analysis:
* `TaintDataflow` analysis for analyzing taint data flow inside methods.
* Taint data flow Analysis Detectors inheriting from `Detector` -> `AbstractTaintDetector` -> `AbstractInjectionDetector` -> `BasicInjectionDetector` for analyzing sinks.

Beside it also contains other detectors that are based on the classic `Detector` interface or `OpcodeStackDetector`.

There are basically 3 types of Taint states
* TAINTED - means the data contains user input. The list of methods producing user input is manually updated in [taint-config](https://github.com/find-sec-bugs/find-sec-bugs/tree/master/findsecbugs-plugin/src/main/resources/taint-config) directory.
* UNKNOWN - means the data is coming from a source that is not known, like a method parameter, unknown method call
* SAFE - means the data is known to be safe, coming from manually configured taint config, safe method return value, a constant or similar.

----

## TaintDataflow - Layer 1


### Taint Analysis Registration

The analysis is registered into FindBugs (SpotBugs) by:
* findbugs.xml: `<EngineRegistrar class="com.h3xstream.findsecbugs.taintanalysis.EngineRegistrar"/>`
* EngineRegistrar:  `new TaintDataflowEngine().registerWith(cache);`
* TaintDataflowEngine: `iac.registerMethodAnalysisEngine(TaintDataflow.class, this);`

There's nothing important there beside the registration.

### Triggering Taint Analysis

Any code in FindBugs (SpotBugs) can request a method taint analysis by calling: `Global.getAnalysisCache().getMethodAnalysis(TaintDataflow.class, methodDescriptor);` which triggers `com.h3xstream.findsecbugs.taintanalysis.TaintDataflowEngine#analyze` (in case it's not already cached by global analysis cache).

The analysis is actually triggered from taint detectors. FindBugs (SpotBugs) calls `com.h3xstream.findsecbugs.injection.AbstractTaintDetector#visitClassContext` which lists class methods in a reverse call order and then performs analysis on each of the method in `AbstractTaintDetector#analyzeMethod`.

`AbstractTaintDetector#analyzeMethod` is responsible for triggering "layer 1" by obtaining TaintDataflow analysis by calling [`AbstractTaintDetector#getTaintDataFlow`](https://github.com/find-sec-bugs/find-sec-bugs/blob/version-1.13.0/findsecbugs-plugin/src/main/java/com/h3xstream/findsecbugs/injection/AbstractTaintDetector.java#L109) -> `Global.getAnalysisCache().getMethodAnalysis(TaintDataflow.class, descriptor)`

This is how the method taint data flow analysis is triggered in `com.h3xstream.findsecbugs.taintanalysis.TaintDataflowEngine#analyze`.

One important thing is that `TaintDataflowEngine` keeps an instance of `TaintConfig` that holds content of TXT files about outer world methods and fields and will be used to save derived analysis result.

### Analysis Execution

`TaintDataflowEngine#analyze` 
1. Initializes TaintAnalysis (with TaintFrameModelingVisitor) and TaintDataflow.
2. Executes the dataflow
3. Finishes the analysis.

**Initialization**

Initialization - nothing important, perhaps only that TaintFrameModelingVisitor creates `TaintMethodConfig` to be saved later into global `TaintConfig` as the analysis result.


**Dataflow execution**

... Where the magic happens ...

FindBugs' (SpotBugs') `Dataflow` execution is the most interesting part. I won't explain how it works because I don't understand it fully and I'm constantly surprised that it works. The important part is that it's using `CFG` (Control Flow Graph) with `FrameDataflowAnalysis` to navigate `Frame`s with data through the code execution. 

Important to say that each Frame models JVM's operand stack for instructions to act on. So every instruction block have it's Frame. The taint analysis pushes and works with `Taint`s instead of real values like JVM would be doing - modelling Taint flow through the method instead of real values.

1. `TaintAnalysis` initializes new `TaintFrame` when we enter the analyzed method (`#initEntryFact`) with taints for incoming method parameters
2. DataFlow iterates through CFG blocks and analyze each block instruction by calling `TaintAnalysis#transferInstruction`.
    1. TaintAnalysis is implemented in a way that it triggers `TaintFrameModelingVisitor` for every instruction visited. 
    2. The visitor does it's magic with TaintFrame based on the instruction and then it leaves.
3. DataFlow transfers from one block to another through "an edge" via `TaintAnalysis#meetInto` and usually only merges the two stacks (from->to) with `TaintAnalysis#mergeValues`.
4. DataFlow transfers into return instruction where `TaintFrameModelingVisitor#visitARETURN` and `#visitReturnInstruction` computes method result.

**Finalization**

Analysis finishes - Here the analysis saves the result calling `TaintFrameModelingVisitor#finishAnalysis` that saves the method config into a global `TaintConfig` instance. When other method calls this analyzed method we will know what Taint it produces based on incoming arguments/parameters.

Sometimes the analysis doesn't finish and throw DataflowAnalysisException "Too many iterations". This is because `BasicAbstractDataflowAnalysis` caches block's start+finish facts and DataFlow repeats data flow analysis through CFG unless it finds a fixed point - no change to every block's result fact. Some methods can be too complex with too many edges and DataFlow analysis is unable to find a stable fixed point within the default 97 cycles, in such cases it's important to increase `dataflow.maxiters` System property.

## Next steps

Once a method has it's own TaintDataflow it's saved into global `AnalysisCache` to be used when needed. Which is right after when we match sinks.

# Sink matching - Layer 2

Matching sinks with taints continues right after deriving method taint data flow analysis.

## Analyzing Sink Locations

To find sinks `AbstractTaintDetector#analyzeMethod()` now iterates over bytecode to find method invocation and analyze it using 
[AbstractTaintDetector#analyzeLocation()](https://github.com/find-sec-bugs/find-sec-bugs/blob/version-1.13.0/findsecbugs-plugin/src/main/java/com/h3xstream/findsecbugs/injection/AbstractTaintDetector.java#L126)


... to be continued