#include "src/services/MongoInstance.h"

namespace synapsys::services {

    mongocxx::instance& mongoInstance() {
        static mongocxx::instance inst{};
        return inst;
    }

}