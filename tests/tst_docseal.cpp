/**
 * @file tst_docseal.cpp
 * @brief The seal on a MongoDB document: what it covers, what it leaves out, and how a change is applied.
 *
 * A document is sealed over its collection and every field but its loose
 * ones; large fields are in it by their hash, so a read may leave them out.
 * Field order does not count, everything else does, integer width included; under
 * another data key, or once Second Apoptosis wiped the key, nothing seals.
 * applyUpdate gives the update operators the server uses the meaning MongoDB
 * gives them, and refuses the positional ones.
 */

#include <QtTest>
#include <sodium.h>

#include <bsoncxx/builder/basic/array.hpp>
#include <bsoncxx/builder/basic/document.hpp>
#include <bsoncxx/types.hpp>

#include "src/security/integrity/DocSeal.h"
#include "src/security/FieldCipher.h"
#include "src/store/mongo/MongoStore.h"

using namespace synapsys::services;
using bsoncxx::builder::basic::kvp;
using bsoncxx::builder::basic::make_array;
using bsoncxx::builder::basic::make_document;

namespace {
    void installKey(char fill) {
        unsigned char key[FieldCipher::kKeyBytes];
        memset(key, fill, sizeof(key));
        FieldCipher::installDataKey(key);
    }

    bsoncxx::types::b_int64 i64(int64_t v) { return bsoncxx::types::b_int64{ v }; }

    /** @brief A sealed document with @p field changed to @p value afterwards, as a database write would. */
    bsoncxx::document::value changed(const bsoncxx::document::value& sealed, const char* field, docseal::Value value) {
        docseal::Doc d = docseal::Doc::from(sealed.view());
        d.set(field, std::move(value));
        return d.toBson();
    }

    bsoncxx::document::value without(const bsoncxx::document::value& sealed, const char* field) {
        docseal::Doc d = docseal::Doc::from(sealed.view());
        d.unset(field);
        return d.toBson();
    }

    bsoncxx::document::value channel() {
        return docseal::sealNew("channels", make_document(kvp("_id", i64(5)), kvp("categoryId", i64(3)),
                                                          kvp("name", "general"), kvp("type", "text")).view());
    }

    docseal::Doc applied(bsoncxx::document::view start, bsoncxx::document::view update) {
        docseal::Doc d = docseal::Doc::from(start);
        if (!docseal::applyUpdate(update)(d)) return docseal::Doc();
        return d;
    }
}

class TestDocSeal : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QVERIFY(sodium_init() >= 0); installKey('\x22'); }
    void cleanupTestCase() { FieldCipher::forgetDataKey(); }

    void aSealIsStableAndCoversEveryField() {
        const auto sealed = channel();
        QVERIFY(docseal::verify("channels", sealed.view()));
        QCOMPARE(sealed.view()["_v"].get_int64().value, int64_t{ 1 });

        QVERIFY(!docseal::verify("channels", changed(sealed, "name", "rules").view()));
        QVERIFY(!docseal::verify("channels", changed(sealed, "categoryId", int64_t{ 4 }).view()));
        QVERIFY(!docseal::verify("channels", changed(sealed, "_v", int64_t{ 2 }).view()));
        QVERIFY(!docseal::verify("channels", changed(sealed, "key", int64_t{ 9 }).view()));  // one added
        QVERIFY(!docseal::verify("channels", without(sealed, "type").view()));
        QVERIFY(!docseal::verify("channels", without(sealed, "_m").view()));
        QVERIFY(!docseal::verify("channels", changed(sealed, "_id", int64_t{ 6 }).view()));
    }

    void aDocumentCannotMoveToAnotherCollection() {
        const auto sealed = channel();
        QVERIFY(!docseal::verify("categories", sealed.view()));
        QVERIFY(docseal::verify("attachment_chunks", sealed.view()));  // not sealed: never checked
    }

    void aCheckedReadAnswersAsVerifyRowForRow() {
        const auto sealed = channel();
        const std::vector<bsoncxx::document::value> rows{ sealed, changed(sealed, "name", "rules"), without(sealed, "_m"),
                                                          changed(sealed, "_id", int64_t{ 6 }) };
        for (const auto& row : rows) {
            QCOMPARE(mongostore::verifiedOne("channels", row).has_value(), docseal::verify("channels", row.view()));
            QCOMPARE(mongostore::verifiedOne("categories", row).has_value(), false);
        }
        QVERIFY(!mongostore::verifiedOne("channels", std::nullopt));
        QVERIFY(mongostore::verifiedOne("channels", sealed)->view() == sealed.view());
    }

    void orderDoesNotCountButIntegerWidthDoes() {
        const auto sealed = channel();
        docseal::Doc d = docseal::Doc::from(sealed.view());
        std::reverse(d.root().fields().begin(), d.root().fields().end());
        QVERIFY(docseal::verify("channels", d.toBson().view()));

        // A reader asking for an int64 reads 0 from an int32: the same number, but not the same field.
        const auto narrow = changed(sealed, "categoryId",
                                    docseal::Value(bsoncxx::types::bson_value::view{ bsoncxx::types::b_int32{ 3 } }));
        QVERIFY(!docseal::verify("channels", narrow.view()));
    }

    // An empty string read back, changed and written again is still one, not a null.
    void emptyValuesStayWhatTheyWere() {
        const auto sealed = docseal::sealNew("messages", make_document(kvp("_id", i64(3)), kvp("kind", "poll"), kvp("target", "")).view());
        QCOMPARE(sealed.view()["target"].type(), bsoncxx::type::k_string);
        const auto again = docseal::Doc::from(sealed.view()).toBson();
        QCOMPARE(again.view()["target"].type(), bsoncxx::type::k_string);
        QVERIFY(docseal::verify("messages", again.view()));
        QVERIFY(!docseal::verify("messages", changed(sealed, "target", docseal::Value()).view()));
    }

    // A key twice: readers would disagree about which one is meant.
    void aKeyTwiceIsRefused() {
        docseal::Doc d = docseal::Doc::from(channel().view());
        d.root().fields().emplace_back("name", docseal::Value("rules"));
        QVERIFY(!docseal::verify("channels", d.toBson().view()));
    }

    void looseFieldsAreOutside() {
        const auto thread = docseal::sealNew("threads", make_document(
            kvp("_id", i64(9)), kvp("channelId", i64(5)), kvp("private", true), kvp("members", make_array(i64(1), i64(2))),
            kvp("messageCount", i64(3)), kvp("followers", make_array(i64(1)))).view());
        QVERIFY(docseal::verify("threads", thread.view()));
        QVERIFY(docseal::verify("threads", changed(thread, "messageCount", int64_t{ 40 }).view()));
        QVERIFY(docseal::verify("threads", without(thread, "followers").view()));
        QVERIFY(!docseal::verify("threads", changed(thread, "private", false).view()));
        QVERIFY(!docseal::verify("threads", changed(thread, "members.1", int64_t{ 7 }).view()));
    }

    void hashedFieldsMayBeLeftOutOnPurposeOnly() {
        const auto page = docseal::sealNew("doc_pages", make_document(
            kvp("_id", i64(11)), kvp("channelId", i64(5)), kvp("title", "Plans"), kvp("content", "long text")).view());
        QVERIFY(docseal::verify("doc_pages", page.view()));

        const auto noContent = without(page, "content");
        QVERIFY(docseal::verify("doc_pages", noContent.view(), { "content" }));
        QVERIFY(!docseal::verify("doc_pages", noContent.view()));                  // gone, not left out
        QVERIFY(!docseal::verify("doc_pages", changed(page, "content", "other text").view()));
        QVERIFY(!docseal::verify("doc_pages", changed(page, "_h.content", "x").view()));
    }

    void updatesMeanWhatMongoDBMakesOfThem() {
        const auto start = make_document(kvp("_id", i64(1)), kvp("tags", make_array("a", "b", "c")),
                                         kvp("n", i64(2)), kvp("inner", make_document(kvp("x", i64(1)))),
                                         kvp("reactions", make_array(make_document(kvp("k", "+1"), kvp("u", make_array(i64(4)))),
                                                                     make_document(kvp("k", "-1"), kvp("u", make_array())))));

        auto d = applied(start.view(), make_document(kvp("$set", make_document(kvp("inner.y", "z"))),
                                                     kvp("$inc", make_document(kvp("n", 3))),
                                                     kvp("$unset", make_document(kvp("inner.x", "")))).view());
        QCOMPARE(d.get("n")->toInt(), int64_t{ 5 });
        QCOMPARE(d.get("inner.y")->toString(), std::string("z"));
        QVERIFY(!d.has("inner.x"));

        d = applied(start.view(), make_document(kvp("$push", make_document(kvp("tags", make_document(
            kvp("$each", make_array("x", "y")), kvp("$position", 0), kvp("$slice", 4)))))).view());
        QCOMPARE(d.get("tags")->items().size(), size_t{ 4 });
        QCOMPARE(d.get("tags.0")->toString(), std::string("x"));
        QCOMPARE(d.get("tags.3")->toString(), std::string("b"));

        d = applied(start.view(), make_document(kvp("$addToSet", make_document(kvp("tags", make_document(
            kvp("$each", make_array("a", "d")))))), kvp("$pull", make_document(kvp("tags", make_document(
            kvp("$in", make_array("b", "c"))))))).view());
        QCOMPARE(d.get("tags")->items().size(), size_t{ 2 });
        QCOMPARE(d.get("tags.1")->toString(), std::string("d"));

        // Field conditions on the items, and an array's size.
        d = applied(start.view(), make_document(kvp("$pull", make_document(kvp("reactions", make_document(
            kvp("u", make_document(kvp("$size", 0)))))))).view());
        QCOMPARE(d.get("reactions")->items().size(), size_t{ 1 });
        d = applied(start.view(), make_document(kvp("$pull", make_document(kvp("reactions", make_document(kvp("k", "+1")))))).view());
        QCOMPARE(d.get("reactions.0.k")->toString(), std::string("-1"));

        // Positional paths are a Mutator's own: refused, nothing changed.
        docseal::Doc untouched = docseal::Doc::from(start.view());
        QVERIFY(!docseal::applyUpdate(make_document(kvp("$addToSet", make_document(kvp("reactions.$.u", i64(5))))).view())(untouched));
    }

    // Last: the wipe is for good.
    void anotherKeyOrAWipedOneSealsNothingAlike() {
        const auto sealed = channel();
        installKey('\x33');
        QVERIFY(!docseal::verify("channels", sealed.view()));
        installKey('\x22');
        QVERIFY(docseal::verify("channels", sealed.view()));

        docseal::wipeKeys();
        QVERIFY(!docseal::verify("channels", sealed.view()));
        QVERIFY(docseal::detail::mac("anything").empty());
    }
};

QTEST_MAIN(TestDocSeal)
#include "tst_docseal.moc"
