
let cy = null;

async function loadNetwork() {

    const status = document.getElementById("graph-status");

    status.textContent = "Loading network data...";

    try {
        const response = await fetch("/api/network-data");

        if (!response.ok) {
            throw new Error("API request failed");
        }

        const data = await response.json();

        if (data.status !== "success") {
            throw new Error(data.message);
        }

        buildNetwork(data.assets);

        status.textContent = "Network data loaded successfully.";

    } catch (error) {
        console.error(error);
        status.textContent = "Unable to load network data.";
    }
}


function buildNetwork(assets) {

    const elements = [];
    const domains = new Set();

    assets.forEach(asset => {
        domains.add(asset.domain);
    });

    domains.forEach(domain => {

        elements.push({
            data: {
                id: "domain-" + domain,
                label: domain,
                type: "DOMAIN",
                value: domain
            }
        });

    });

    assets.forEach(asset => {

        const assetId = "asset-" + asset.id;

        elements.push({
            data: {
                id: assetId,
                label: asset.value,
                type: asset.asset_type,
                value: asset.value,
                source: asset.source,
                status: asset.status,
                domain: asset.domain
            }
        });

        elements.push({
            data: {
                id: "edge-" + asset.id,
                source: "domain-" + asset.domain,
                target: assetId
            }
        });

    });

    if (cy) {
        cy.destroy();
    }

    cy = cytoscape({

        container: document.getElementById("network-graph"),

        elements: elements,

        style: [

            {
                selector: "node",
                style: {
                    "label": "data(label)",
                    "color": "#ffffff",
                    "font-size": "11px",
                    "text-wrap": "wrap",
                    "text-max-width": "130px",
                    "text-valign": "bottom",
                    "text-margin-y": 8,
                    "background-color": "#7357df",
                    "width": 40,
                    "height": 40,
                    "border-width": 2,
                    "border-color": "#a78bfa"
                }
            },

            {
                selector: 'node[type = "DOMAIN"]',
                style: {
                    "background-color": "#22c55e",
                    "width": 65,
                    "height": 65,
                    "font-size": "14px",
                    "font-weight": "bold"
                }
            },

            {
                selector: 'node[type = "SUBDOMAIN"]',
                style: {
                    "background-color": "#06b6d4"
                }
            },

            {
                selector: 'node[type = "A"], node[type = "AAAA"]',
                style: {
                    "background-color": "#eab308"
                }
            },

            {
                selector: "edge",
                style: {
                    "width": 2,
                    "line-color": "#475569",
                    "target-arrow-color": "#64748b",
                    "target-arrow-shape": "triangle",
                    "curve-style": "bezier"
                }
            },

            {
                selector: ":selected",
                style: {
                    "border-color": "#ffffff",
                    "border-width": 4
                }
            }

        ],

        layout: {
            name: "cose",
            animate: true,
            nodeRepulsion: 8000,
            idealEdgeLength: 130,
            padding: 50
        }

    });

    cy.on("tap", "node", function(event) {

        const data = event.target.data();

        const details = document.getElementById("asset-details");

        details.replaceChildren();

        const fields = {
            "Asset Name": data.value || data.label,
            "Asset Type": data.type,
            "Domain": data.domain || data.value,
            "Source": data.source || "Primary Domain",
            "Status": data.status || "Registered"
        };

        Object.entries(fields).forEach(([key, value]) => {

            const row = document.createElement("div");
            row.className = "detail-row";

            const label = document.createElement("span");
            label.textContent = key;

            const content = document.createElement("strong");
            content.textContent = value;

            row.append(label, content);
            details.appendChild(row);

        });

    });

    document.getElementById("total-assets").textContent =
        cy.nodes().length;

    document.getElementById("total-edges").textContent =
        cy.edges().length;

    cy.fit(undefined, 50);
}


function fitGraph() {

    if (!cy) return;

    cy.fit(undefined, 50);

}


function resetGraph() {

    if (!cy) return;

    cy.layout({
        name: "cose",
        animate: true,
        nodeRepulsion: 8000,
        idealEdgeLength: 130,
        padding: 50
    }).run();

}


document.addEventListener(
    "DOMContentLoaded",
    loadNetwork
);
