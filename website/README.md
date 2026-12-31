# ZERQON website

Static website from revision a56fe0920bfb6f5295d8d9492f6078067d22f3cf.

Extract this archive, open the folder containing dist in VS Code and run in the terminal

    py -m http.server 8000 --bind 127.0.0.1 --directory dist

Visit http://127.0.0.1:8000/ and use Ctrl+C to stop. On Linux or macOS use python3 instead of py.

The dist folder is the web root. No build or package installation is required.

- index.html contains the homepage, CSS, platform selector and module list.
- tour.js contains the capability directory, filters and screen navigation.
- logo.svg is the brand asset and favicon.svg is the tab icon.
- console.html contains the compiled React demo, styles and sample data. Changes to the inline script require a matching SHA-256 hash in the page policy.

The site repository stores the compiled console only. The original React components are in web/src of your ZERQON project. The preview includes offline adaptations. No scanner engine or release binaries are included.
