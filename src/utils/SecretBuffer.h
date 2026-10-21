/**
 * @file SecretBuffer.h
 * @brief A few bytes of secret in memory that never swaps, never moves and is zeroed when done.
 * @author SashexSRB
 *
 * For the server passphrase and the keys it opens. The bytes live in a page of
 * their own from sodium_malloc: locked out of swap, fenced by guard pages, and
 * wiped when the buffer goes. Nothing is ever copied out into a std::string or
 * a QString, whose old storage would linger wherever the allocator left it.
 */

#pragma once

#include <sodium.h>

#include <cstddef>
#include <cstring>
#include <new>

namespace synapsys::utils {

    /**
     * @class SecretBuffer
     * @brief A fixed-capacity, locked buffer of secret bytes.
     */
    class SecretBuffer {
    public:
        /**
         * @param capacity The most bytes it will ever hold.
         * @throws std::bad_alloc if the locked page cannot be had.
         */
        explicit SecretBuffer(std::size_t capacity) : capacity_(capacity) {
            data_ = static_cast<unsigned char*>(sodium_malloc(capacity_ == 0 ? 1 : capacity_));
            if (!data_) throw std::bad_alloc();
            sodium_memzero(data_, capacity_ == 0 ? 1 : capacity_);
        }

        ~SecretBuffer() { if (data_) sodium_free(data_); }

        SecretBuffer(const SecretBuffer&) = delete;
        SecretBuffer& operator=(const SecretBuffer&) = delete;

        /** @brief The bytes held. */
        unsigned char* data() { return data_; }
        const unsigned char* data() const { return data_; }

        /** @brief How many bytes are held. */
        std::size_t size() const { return size_; }

        /** @brief The most it can hold. */
        std::size_t capacity() const { return capacity_; }

        bool empty() const { return size_ == 0; }

        /**
         * @brief Says how many bytes are held, after writing into data() directly.
         * @return false, holding nothing, if @p size is more than fits.
         */
        bool setSize(std::size_t size) {
            if (size > capacity_) { clear(); return false; }
            size_ = size;
            return true;
        }

        /** @return false, unchanged, when it is full. */
        bool push(unsigned char byte) {
            if (size_ >= capacity_) return false;
            data_[size_++] = byte;
            return true;
        }

        /** @brief Takes off the last character, every byte of it, so a backspace never leaves half of one. */
        void popCharacter() {
            while (size_ > 0) {
                const unsigned char last = data_[--size_];
                data_[size_] = 0;
                if ((last & 0xC0) != 0x80) break;
            }
        }

        /** @brief How many characters are held, for drawing a dot per character. */
        std::size_t characters() const {
            std::size_t count = 0;
            for (std::size_t i = 0; i < size_; ++i)
                if ((data_[i] & 0xC0) != 0x80) ++count;
            return count;
        }

        /** @brief Zeroes everything and holds nothing. */
        void clear() {
            sodium_memzero(data_, capacity_ == 0 ? 1 : capacity_);
            size_ = 0;
        }

        /** @brief The same bytes, compared in time that depends only on the lengths. */
        bool sameAs(const SecretBuffer& other) const {
            return size_ == other.size_ && sodium_memcmp(data_, other.data_, size_) == 0;
        }

        /** @brief Copies another's bytes in, replacing these. @return false if they do not fit. */
        bool assign(const SecretBuffer& other) {
            if (other.size_ > capacity_) return false;
            clear();
            std::memcpy(data_, other.data_, other.size_);
            size_ = other.size_;
            return true;
        }

    private:
        unsigned char* data_ = nullptr;
        std::size_t capacity_ = 0;
        std::size_t size_ = 0;
    };

}
