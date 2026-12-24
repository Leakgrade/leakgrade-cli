//! What the engine found in the answers of a run, compared with the captures.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::scope::clean;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holds {
    /// Values that only the owner was shown, in these fields.
    OwnerData(String),
    /// The object that was asked for, without a value from the capture.
    SameObject,
    /// None of the values that the owner was shown.
    NotTheirs,
    /// Nobody can say: it is for the user to read.
    Unknown,
}

#[derive(Debug, Default)]
pub struct Answers(BTreeMap<String, Holds>);

impl Answers {
    /// None when it cannot be read.
    pub fn read(doc: &Value) -> Option<Answers> {
        let answer = |item: &Value| {
            let holds = match item["result"].as_str()? {
                "owner_data" => {
                    let names = item["fields"].as_array()?.iter();
                    let names: Vec<&str> = names.filter_map(Value::as_str).collect();
                    Holds::OwnerData(clean(&names.join(", ")))
                }
                "same_object" => Holds::SameObject,
                "other_data" | "empty" => Holds::NotTheirs,
                _ => Holds::Unknown,
            };
            Some((item["id"].as_str()?.to_string(), holds))
        };
        let items = doc["items"].as_array()?.iter();
        items.map(answer).collect::<Option<_>>().map(Answers)
    }

    pub fn of(&self, test: &str) -> Holds {
        self.0.get(test).cloned().unwrap_or(Holds::Unknown)
    }
}
