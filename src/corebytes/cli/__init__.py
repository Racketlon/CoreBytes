"""
CoreBytes CLI Package

The command line interface is split by concern instead of living in one
large module:

    main.py       entry point - parses arguments and calls the pipeline
    context.py    shared console, AI client, engine and collected facts
    arguments.py  every command line option
    launcher.py   resolve a path, follow launcher scripts
    display.py    welcome banner, policy panel, error panels
    stages.py     the analysis stages (OSINT, static, dynamic, sandbox, AI)
    verdict.py    turn stage results into a run/safe verdict and a brief
    cache_view.py show a cached result instead of re-running the pipeline
    access.py     the human verification gate
    pipeline.py   run the stages in order and remember the verdict
"""
