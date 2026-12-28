//! Standalone schema-emission probe. No HTTP handlers or worker dependencies.
#![allow(dead_code)]
use utoipa::{OpenApi, ToSchema, openapi::OpenApiVersion};

#[derive(ToSchema)]
struct Snapshot {
    revision: String,
}

#[derive(ToSchema)]
struct Event {
    id: String,
    event: String,
    data: String,
}

#[utoipa::path(get, path = "/snapshot", responses((status = 200, body = Snapshot)))]
fn lookup() {}

#[utoipa::path(get, path = "/events", responses(
    (status = 200, description = "Updates", content_type = "text/event-stream", item_schema = Event)
))]
fn updates() {}

#[derive(OpenApi)]
#[openapi(paths(lookup), components(schemas(Snapshot)))]
struct Poll;

#[derive(OpenApi)]
#[openapi(paths(lookup, updates), components(schemas(Snapshot, Event)))]
struct Stream;

fn main() {
    let compat = serde_json::to_value(Poll::openapi()).unwrap();
    assert_eq!(compat["openapi"], "3.1.0");
    assert!(!compat.to_string().contains("itemSchema"));
    assert!(compat["paths"].get("/events").is_none());

    let mut doc = Stream::openapi();
    let auto = serde_json::to_value(&doc).unwrap();
    // The attribute alone does not select 3.2.
    assert_eq!(auto["openapi"], "3.1.0");
    assert!(auto.to_string().contains("itemSchema"));
    doc.openapi = OpenApiVersion::Version32;
    let stream = serde_json::to_value(doc).unwrap();
    assert_eq!(stream["openapi"], "3.2.0");
    let content = &stream["paths"]["/events"]["get"]["responses"]["200"]["content"];
    assert_eq!(
        content["text/event-stream"]["itemSchema"]["$ref"],
        "#/components/schemas/Event"
    );
    assert_eq!(stream["paths"]["/snapshot"], compat["paths"]["/snapshot"]);
    assert_eq!(
        stream["components"]["schemas"]["Snapshot"],
        compat["components"]["schemas"]["Snapshot"]
    );
    println!("{compat}\n{stream}");
}
