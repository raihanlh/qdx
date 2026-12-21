db = db.getSiblingDB("qdx_demo");
db.items.insertMany([
  { sku: "widget-a", qty: 10, tags: ["hardware", "featured"] },
  { sku: "widget-b", qty: 25, tags: ["software"] }
]);
