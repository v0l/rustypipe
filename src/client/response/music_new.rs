use serde::Deserialize;

use super::{
    SectionList, Tab,
    music_item::{Grid, SingleColumnBrowseResult},
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MusicNew {
    pub contents: SingleColumnBrowseResult<Tab<SectionList<Grid>>>,
}
