This pages serves as notes documenting the taint data flow analysis and how it's implemented in Find Security Bugs.

# Intro

The whole point of taint data flow analysis is to find when a dirty/tainted data hits vulnerable sink, in other words: when the shit hits the fan.

Here we don't discuss what is taint data flow analysis, what is a taint or what is a sink. Just in short - the analysis is trying to connect user input (taint) with dangerous application methods (sinks). When a tainted data hit a sink it means a problem - user input hits sensitive application method. So an attacker can trigger a vulnerability.

The approach usually doesn't work flawlessly because:
* There is context outside of reach - application classes that are analyzed are usually only a part of a bigger picture with frameworks and JDK behind. It's discouraged to analyze everything so the implementation must make "shortcuts" in forms of manual [taint configuration files](https://github.com/find-sec-bugs/find-sec-bugs/tree/master/findsecbugs-plugin/src/main/resources).
* The implementation doesn't analyze all possible ways how data can reach sinks with full context-sensitive analysis, evaluating all if-conditions (reachability) or building every possible heap to connect each field and variable with data on heap (points-to analysis). When it's not known it gets UNKNOWN taint.
* There are heap storages that are "hidden" like object fields, Java collections and similar. Without context-sensitive analysis it doesn't know under which key a hashmap stores tainted value or what is the index of an list.
* There are call graphs where the implementation is unable to connect the dots so it loses track of the taint before it can hit a sink. For example using Java reflection. Without proper string-solving analysis that would be done in FindBugs (SpotBugs) it's impossible to follow the track.
* There are call graphs where it over-connects the dots. For example having CFG reaching a list of classes implementing an interface. Having one of the implementation class vulnerable the implementation has to assume the whole list to be vulnerable because it doesn't know which class is picked from the list to continue CFG.


The approach in Find Security Bugs has 2 phases; on a high level:
1. Analyze the data flow inside an analyzed method and assign a "label" to each data flowing through the method. The "label" is `Taint` class with context information. If it's based on user input then assign a "dirty" flag - `State.TAINTED`, if it's safe to use (the data is a string constant) then assign `State.SAFE`, if it can't reason then assign `State.UNKNOWN`.
2. Once a method is analyzed with `TaintDataflow` instance the implementation brings manually curated list of sinks (every detector has different ones), iterate over calls in the method and analyze what/if a tainted data flows into the sinks in the method.

This workflow is executed in each taint analysis based detector where for each analyzed class:
* The detector gets list of class' methods in a reverse call order
* Process each method and:
  * Get TaintDataflow analysis of this method (phase 1) 
  * Run phase 2 by going over the method bytecode instructions to find "invoke"s
  * If the method is invoking one of it's "sinks" then analyze the taint reaching the sink and report bug (or wait for later)

Each detector is called in 2nd phase of FindBugs (SpotBugs) execution plan and applied on each app class file sorted by methods reversed call order.

Why is reverse call order so important? Because this way it can first analyze the tree leaves - methods that don't depend on others. Once those methods are analyzed the implementation has already some hints when it comes to calling these methods by others.

Both phases are trying to be inter-procedural - connecting multiple methods. To keep the state after each method intra-procedural analysis:
1. TaintDataflow analysis is pushing the derived result of the analyzed method (output taint) back into taint config class. Methods analyzed in a reverse call order (from bottom up) ensure to first process methods that don't depend on others. It derives how the method manipulates it's parameters (arguments) and what is the taint of the method call and stores it for later use. This is useful when another method calls the already analyzed method, the result taint config is used to reason about method arguments and return value.
2. Sink detectors are saving call site + parent method when a taint hits their sinks. This helps propagate the sink up in the CFG when the data flows into the method using method parameters.

So the implementation is going both ways (1) TaintDataflow analysis is deriving how data is tainted through the CFG - bottom up, (2) how sinks are called with data through CFG - bottom up, until we analyze all methods. Then we can say if a sink is hit with real user input or method is not used, despite having a vulnerability.

The drawback is that the whole process have to save the whole package of data in memory:
* There are loaded taint configs and sink configs during startup (TXT files)
* There are derived new method configs during taint data flow
* There are derived sink propagation in each detector

And each class bytecode is analyzed several times, once during TaintDataflow and then every time with every Detector build TaintFrames and Taints during data flow analysis.

*Note: It's important to say that the implementation is NOT context-sensitive analysis because it analyzes each method only once, not for every call site.*

----

# Going into code

FindSecBugs exports 2 main features to FindBugs (now SpotBugs) related to the taint data flow analysis:
* `TaintDataflow` analysis for analyzing methods
* Taint data flow Analysis Detectors inheriting from `Detector` -> `AbstractTaintDetector` -> `AbstractInjectionDetector` -> `BasicInjectionDetector` for analyzing sinks

Beside it also contains other detectors that are based on the classic `Detector` interface or `OpcodeStackDetector`.

There are basically 3 types of Taint states 
* TAINTED - means the data contains user input. The list of methods producing user input is manually updated in [taint-config](https://github.com/find-sec-bugs/find-sec-bugs/tree/master/findsecbugs-plugin/src/main/resources/taint-config) directory.
* UNKNOWN - means the data is coming from a source that is not known
* SAFE - means the data is known to be safe, coming from manually configured taint config, safe method return value, a constant or similar.

----

## TaintDataflow Analysis


The analysis is registered into FindBugs (SpotBugs) by:
* findbugs.xml: `<EngineRegistrar class="com.h3xstream.findsecbugs.taintanalysis.EngineRegistrar"/>`
* EngineRegistrar:  `new TaintDataflowEngine().registerWith(cache);`
* TaintDataflowEngine: `iac.registerMethodAnalysisEngine(TaintDataflow.class, this);`

Any code in FindBugs (SpotBugs) can request a method taint analysis by calling: `Global.getAnalysisCache().getMethodAnalysis(TaintDataflow.class, methodDescriptor);` which triggers `com.h3xstream.findsecbugs.taintanalysis.TaintDataflowEngine#analyze` (in case it's not already cached by global analysis cache).


TBD...