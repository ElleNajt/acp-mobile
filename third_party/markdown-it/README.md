The browser bundle and MIT license are from markdown-it 15.2.1.
To reproduce these files in this directory, run:

    npm pack markdown-it@15.2.1 --ignore-scripts
    tar -xOf markdown-it-15.2.1.tgz package/dist/browser/markdown-it.umd.min.js > markdown-it.umd.min.js
    tar -xOf markdown-it-15.2.1.tgz package/LICENSE > LICENSE

Only the Go build is needed to run the app. Run the renderer tests from
the repository root with `node --test markdown.test.cjs`.
