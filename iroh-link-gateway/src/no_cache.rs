//! Stand-ins for the store and its saves without the `cache` feature.

use std::ops::Range;

use bytes::Bytes;
use iroh::endpoint::Connection;
use iroh_blobs::{Hash, format::collection::Collection};
use n0_future::boxed::BoxStream;
use n0_mainline::MutableItem;

use crate::{Gateway, HttpError, NoCollection, PkarrName};

/// A store the gateway cannot have without the `cache` feature.
#[derive(Clone)]
pub(crate) enum Local {}

impl Local {
    pub(crate) async fn prefix(&self, _: Hash, _: u64) -> Option<(u64, Vec<u8>)> {
        match *self {}
    }

    pub(crate) async fn size(&self, _: Hash) -> Option<u64> {
        match *self {}
    }

    pub(crate) async fn load_collection(
        &self,
        _: Hash,
    ) -> Result<(Collection, Hash), NoCollection> {
        match *self {}
    }

    pub(crate) async fn touch_collection(&self, _: Hash, _: Hash, _: Option<&str>) {
        match *self {}
    }

    pub(crate) async fn keep_collection(&self, _: Hash, _: Hash, _: &Collection, _: Option<&str>) {
        match *self {}
    }

    pub(crate) async fn caches(&self, _: &str, _: u64) -> bool {
        match *self {}
    }

    pub(crate) async fn has(&self, _: Hash, _: &Range<u64>) -> bool {
        match *self {}
    }

    pub(crate) async fn read(
        self,
        _: Gateway,
        _: Hash,
        _: Hash,
        _: Option<Connection>,
        _: Range<u64>,
        _: Option<&str>,
    ) -> Result<BoxStream<std::io::Result<Bytes>>, HttpError> {
        match self {}
    }

    pub(crate) async fn records(
        &self,
        _: &PkarrName,
    ) -> (Option<MutableItem>, Option<MutableItem>) {
        match *self {}
    }

    pub(crate) async fn complete(&self, _: Hash) -> bool {
        match *self {}
    }

    pub(crate) async fn keep_record(&self, _: &[u8; 32], _: &MutableItem) -> MutableItem {
        match *self {}
    }

    pub(crate) fn cache_tables(&self, _: &str) -> String {
        match *self {}
    }
}

impl Gateway {
    /// Does nothing: there are no saves.
    pub(crate) async fn stop_saves(&self) {}

    /// Does nothing: there are no offline names.
    pub(crate) async fn follow_key(&self, _: &[u8; 32], _: &MutableItem) {}
}
