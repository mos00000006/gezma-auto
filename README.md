# GEZMA AUTO — Website v1.0

A standalone dealership showroom. No build command, framework, API keys or external image hosting needed. All nine vehicle photos and the supplied logo are embedded in index.html.

## Publish on GitHub Pages
1. Create a new public repository named `gezma-auto` in your GitHub account.
2. Upload `index.html` and `.nojekyll` to the root of the repository and commit to `main`.
3. Open Settings > Pages. Under Build and deployment, choose Deploy from a branch, then `main` and `/ (root)`. Save.
4. Use the published URL displayed in Settings > Pages.

## Before going live
- Add the real WhatsApp number in `const DEALER={whatsapp:''}` in index.html (international format, digits only). Until then, the enquiry dialog only prepares/copies the message and does not send it.
- Confirm the price, availability and seller-supplied vehicle condition statements.
- Confirm permission to publish all photos, including the service-book image and registration plates.
- Add verified dealership location and contact details when supplied.

## Add vehicles
Edit the INVENTORY array inside index.html. Duplicate an object, update the unique ID, specs, features and photos. The catalogue, filters and detail gallery use this array. The homepage featured vehicle is currently fixed to the Polo Vivo; update the hero copy and photos if the featured vehicle changes.