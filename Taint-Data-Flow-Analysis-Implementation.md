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

**Inter-procedural or intra-procedural**

Both taint analysis layers are trying to be inter-procedural - connecting multiple methods. To keep the state after each method intra-procedural analysis:
1. TaintDataflow analysis is pushing the derived result of the analyzed method (output taint) back into taint config class. Methods analyzed in a reverse call order (from bottom up) ensure to first process methods that don't depend on others. It derives how the method manipulates it's parameters (arguments) and what is the taint of the method call and stores it for later use. This is useful when another method calls the already analyzed method, the result taint config is used to reason about method arguments and return value.
2. Sink detectors are saving call site + parent method when a taint hits their sinks. This helps propagate the sink up in the CFG when the data flows into the method using method parameters.

So the implementation is building the information bottom-up on both sides (1) TaintDataflow analysis is deriving how data is tainted through the CFG (2) how sinks are called with data through CFG, until we analyze all methods. Then we can say if a sink is hit with real user input or method is not used, despite having a vulnerability.


**CPU + Memory drawbacks**

Memory drawback: the whole process have to save the whole package of data in memory:
* There are taint configs and sink configs loaded during startup from TXT files
* There are derived new method configs during taint data flow
* There are derived sinks and their propagation saved in each detector run

CPU drawback: each analyzed class bytecode is processed several times, once during TaintDataflow and then every time with every Detector. Since TaintAnalysis is stateless it executes the dataflow every time for a specified code block.

So the more files are analyzed the bigger memory consumption is and more CPU it takes to traverse through memory structures. Hence it's discouraged to analyze everything at once unless you have lot of CPU+Memory.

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


----

# Code Overview

FindSecBugs exports 2 main features to FindBugs (SpotBugs) related to the taint data flow analysis:
* `TaintDataflow` analysis for analyzing methods
* Taint data flow Analysis Detectors inheriting from `Detector` -> `AbstractTaintDetector` -> `AbstractInjectionDetector` -> `BasicInjectionDetector` for analyzing sinks

Beside it also contains other detectors that are based on the classic `Detector` interface or `OpcodeStackDetector`.

There are basically 3 types of Taint states 
* TAINTED - means the data contains user input. The list of methods producing user input is manually updated in [taint-config](https://github.com/find-sec-bugs/find-sec-bugs/tree/master/findsecbugs-plugin/src/main/resources/taint-config) directory.
* UNKNOWN - means the data is coming from a source that is not known, like a method parameter, unknown method call
* SAFE - means the data is known to be safe, coming from manually configured taint config, safe method return value, a constant or similar.

----

## TaintDataflow 


# Analysis Registration


The analysis is registered into FindBugs (SpotBugs) by:
* findbugs.xml: `<EngineRegistrar class="com.h3xstream.findsecbugs.taintanalysis.EngineRegistrar"/>`
* EngineRegistrar:  `new TaintDataflowEngine().registerWith(cache);`
* TaintDataflowEngine: `iac.registerMethodAnalysisEngine(TaintDataflow.class, this);`

Any code in FindBugs (SpotBugs) can request a method taint analysis by calling: `Global.getAnalysisCache().getMethodAnalysis(TaintDataflow.class, methodDescriptor);` which triggers `com.h3xstream.findsecbugs.taintanalysis.TaintDataflowEngine#analyze` (in case it's not already cached by global analysis cache).



There's nothing important with this calls, it's used only for registering 