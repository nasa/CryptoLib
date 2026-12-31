# Copyright (C) 2009 - 2022 National Aeronautics and Space Administration.
# All Foreign Rights are Reserved to the U.S. Government.
# 
# This software is provided "as is" without any warranty of any kind, either expressed, implied, or statutory,
# including, but not limited to, any warranty that the software will conform to specifications, any implied warranties
# of merchantability, fitness for a particular purpose, and freedom from infringement, and any warranty that the
# documentation will conform to the program, or any warranty that the software will be error free.
# 
# In no event shall NASA be liable for any damages, including, but not limited to direct, indirect, special or
# consequential damages, arising out of, resulting from, or in any way connected with the software or its
# documentation, whether or not based upon warranty, contract, tort or otherwise, and whether or not loss was sustained
# from, or arose out of the results of, or use of, the software, documentation or services provided hereunder.
# 
# ITC Team
# NASA IV&V
# jstar-development-team@mail.nasa.gov

set(PROJECT_TEST_DIR ${CMAKE_BINARY_DIR})

if(KEY_FILE)
    add_test(NAME UT_KEY_FILE
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_key_file
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})
endif()

option(TEST_WOLFSSL_MLKEM "Build wolfSSL ML-KEM-1024 proof-of-concept tests" OFF)
if(TEST_WOLFSSL_MLKEM)
    if(NOT CRYPTO_WOLFSSL OR NOT KEY_INTERNAL OR NOT SA_INTERNAL)
        message(FATAL_ERROR "TEST_WOLFSSL_MLKEM requires CRYPTO_WOLFSSL, KEY_INTERNAL, and SA_INTERNAL")
    endif()
    if(NOT EXISTS "${WOLFSSL_INCLUDE_DIR}/wolfssl/wolfcrypt/wc_mlkem.h")
        message(FATAL_ERROR
            "TEST_WOLFSSL_MLKEM requires wolfSSL with wolfssl/wolfcrypt/wc_mlkem.h and ML-KEM-1024 support. "
            "Select a compatible installation with WOLFSSL_ROOT, or set TEST_WOLFSSL_MLKEM=OFF "
            "to build the regular wolfSSL backend without the proof-of-concept tests.")
    endif()
    add_test(NAME UT_WOLF_MLKEM
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_wolf_mlkem
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})
endif()

add_test(NAME UT_FRAME_BOUNDS
         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_frame_bounds
         WORKING_DIRECTORY ${PROJECT_TEST_DIR})

# add_test(NAME Process_Security
#          COMMAND ${PROJECT_BINARY_DIR}/bin/process_security tc ${PROJECT_TEST_DIR}/data/tc4.1.dat
#          WORKING_DIRECTORY ${PROJECT_TEST_DIR})

add_test(NAME UT_TC_APPLY
         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_tc_apply 
         WORKING_DIRECTORY ${PROJECT_TEST_DIR})

add_test(NAME UT_TC_PROCESS
        COMMAND ${PROJECT_BINARY_DIR}/bin/ut_tc_process
        WORKING_DIRECTORY ${PROJECT_TEST_DIR})

add_test(NAME UT_CRYPTO_CONFIG
         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_crypto_config 
         WORKING_DIRECTORY ${PROJECT_TEST_DIR})

add_test(NAME UT_CRYPTO
         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_crypto 
         WORKING_DIRECTORY ${PROJECT_TEST_DIR})

add_test(NAME UT_AOS_APPLY
         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_aos_apply
         WORKING_DIRECTORY ${PROJECT_TEST_DIR})

add_test(NAME UT_AOS_PROCESS
         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_aos_process
         WORKING_DIRECTORY ${PROJECT_TEST_DIR})

add_test(NAME UT_TM_APPLY
         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_tm_apply 
         WORKING_DIRECTORY ${PROJECT_TEST_DIR})

add_test(NAME UT_TM_PROCESS
         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_tm_process 
         WORKING_DIRECTORY ${PROJECT_TEST_DIR})
if(CRYPTO_EPROC)        
    add_test(NAME UT_EP_MC
            COMMAND ${PROJECT_BINARY_DIR}/bin/ut_ep_mc 
            WORKING_DIRECTORY ${PROJECT_TEST_DIR})
            
    add_test(NAME UT_EP_SA_MGMT
            COMMAND ${PROJECT_BINARY_DIR}/bin/ut_ep_sa_mgmt 
            WORKING_DIRECTORY ${PROJECT_TEST_DIR})
            
    add_test(NAME UT_EP_KEY_MGMT
            COMMAND ${PROJECT_BINARY_DIR}/bin/ut_ep_key_mgmt 
            WORKING_DIRECTORY ${PROJECT_TEST_DIR})
endif()

if(CRYPTO_OPENSSL)
    add_test(NAME UT_OPENSSL COMMAND ${PROJECT_BINARY_DIR}/bin/ut_openssl WORKING_DIRECTORY ${PROJECT_TEST_DIR})
endif()

if(CRYPTO_LIBGCRYPT AND NOT CRYPTO_WOLFSSL)
    add_test(NAME UT_AES_GCM_SIV
            COMMAND ${PROJECT_BINARY_DIR}/bin/ut_aes_gcm_siv
            WORKING_DIRECTORY ${PROJECT_TEST_DIR})
endif()

if(SA_FILE)
    add_test(NAME UT_SA_SAVE
            COMMAND ${PROJECT_BINARY_DIR}/bin/ut_sa_save 
            WORKING_DIRECTORY ${PROJECT_TEST_DIR})
endif()

if(CRYPTO_WOLFSSL)
    add_test(NAME UT_WOLF_TAG_BOUNDS
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_wolf_tag_bounds
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})
endif()

if(SA_FILE AND NOT SA_SAVE_DIRECTORY)
    # The default SA path is relative to the process working directory. Keep
    # internal suites' fixtures private and give each suite its own save file.
    get_property(INTERNAL_TESTS DIRECTORY PROPERTY TESTS)
    foreach(TEST_NAME IN LISTS INTERNAL_TESTS)
        set(TEST_WORK_DIR "${CMAKE_CURRENT_BINARY_DIR}/work/${TEST_NAME}")
        if(IS_SYMLINK "${TEST_WORK_DIR}")
            message(FATAL_ERROR "Internal test working directory is a symlink: ${TEST_WORK_DIR}")
        endif()
        file(MAKE_DIRECTORY "${TEST_WORK_DIR}")
        execute_process(COMMAND chmod 0700 "${TEST_WORK_DIR}" RESULT_VARIABLE CHMOD_RESULT)
        if(NOT CHMOD_RESULT STREQUAL "0")
            message(FATAL_ERROR "Could not make internal test working directory private: ${TEST_WORK_DIR}")
        endif()
        set_tests_properties(${TEST_NAME} PROPERTIES WORKING_DIRECTORY "${TEST_WORK_DIR}")
    endforeach()
endif()

# add_test(NAME UT_MARIADB
#          COMMAND ${PROJECT_BINARY_DIR}/bin/ut_mariadb
#          WORKING_DIRECTORY ${PROJECT_TEST_DIR})

if((KMC_MDB_DB OR KMC_MDB_RH))
    add_test(NAME UT_KMC_RESPONSE_BOUNDS
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_kmc_response_bounds
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})
    add_test(NAME UT_TC_KMC
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_tc_kmc
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})

    add_test(NAME UT_KMC_CAM
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_kmc_cam
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})
          
    # add_test(NAME UT_SADB_ERR_CASES_KMC_CRYPTO
    #          COMMAND ${PROJECT_BINARY_DIR}/bin/ut_sa_err_cases_kmc_crypto
    #          WORKING_DIRECTORY ${PROJECT_TEST_DIR})
    
    # add_test(NAME UT_MYSQL_TLS_CONNECTION
    #          COMMAND ${PROJECT_BINARY_DIR}/bin/ut_mysql_tls_connection
    #          WORKING_DIRECTORY ${PROJECT_TEST_DIR})

    #add_test(NAME UT_MYSQL_M_TLS_CONNECTION
    #         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_mysql_m_tls_connection
    #         WORKING_DIRECTORY ${PROJECT_TEST_DIR})
             
    add_test(NAME UT_MARIADB
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_mariadb
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})

    add_test(NAME UT_B64
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_b64
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})

    add_test(NAME UT_B64URL
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_b64url
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})
    
    add_test(NAME UT_KMC_CRYPTO
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_kmc_crypto
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})

    # add_test(NAME UT_KMC_CRYPTO_WITH_MTLS_SADB
    #          COMMAND ${PROJECT_BINARY_DIR}/bin/ut_kmc_crypto_with_mtls_sadb
    #          WORKING_DIRECTORY ${PROJECT_TEST_DIR})
    
    # This Test cannot yet be accomplished.  Need CAM
    #add_test(NAME UT_KMC_CRYPTO_CAM
    #         COMMAND ${PROJECT_BINARY_DIR}/bin/ut_kmc_crypto_cam
    #         WORKING_DIRECTORY ${PROJECT_TEST_DIR})

    # add_test(NAME UT_KMC_CRYPTO_AUTH_ONLY
    #          COMMAND ${PROJECT_BINARY_DIR}/bin/ut_kmc_crypto_auth_only
    #          WORKING_DIRECTORY ${PROJECT_TEST_DIR})

    add_test(NAME UT_TM_KMC
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_tm_kmc
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})

    add_test(NAME UT_AOS_KMC
             COMMAND ${PROJECT_BINARY_DIR}/bin/ut_aos_kmc
             WORKING_DIRECTORY ${PROJECT_TEST_DIR})
endif()


include_directories(include)
include_directories(../include) 

file( GLOB UNIT_FILES unit/*.c)
foreach(SOURCE_PATH ${UNIT_FILES})
    get_filename_component(EXECUTABLE_NAME ${SOURCE_PATH} NAME_WE)

    if(EXECUTABLE_NAME STREQUAL "ut_openssl" AND NOT CRYPTO_OPENSSL)
        continue()
    endif()
    if(EXECUTABLE_NAME STREQUAL "ut_aes_gcm_siv" AND NOT CRYPTO_LIBGCRYPT)
        continue()
    endif()
    if(EXECUTABLE_NAME STREQUAL "ut_wolf_tag_bounds" AND NOT CRYPTO_WOLFSSL)
        continue()
    endif()
    if(EXECUTABLE_NAME STREQUAL "ut_key_file" AND NOT KEY_FILE)
        continue()
    endif()
    if(EXECUTABLE_NAME STREQUAL "ut_wolf_mlkem" AND NOT TEST_WOLFSSL_MLKEM)
        continue()
    endif()

    # if((NOT TEST_ENC) AND ${EXECUTABLE_NAME} STREQUAL et_dt_validation)
    #     continue()
    # else()
    add_executable(${EXECUTABLE_NAME} ${SOURCE_PATH}) 
    string(TOUPPER "${EXECUTABLE_NAME}" TEST_NAME)
    if(TEST_NAME IN_LIST INTERNAL_TESTS)
        get_property(TEST_WORK_DIR TEST "${TEST_NAME}" PROPERTY WORKING_DIRECTORY)
        target_compile_definitions(${EXECUTABLE_NAME} PRIVATE "CRYPTO_TEST_WORK_DIR=\"${TEST_WORK_DIR}\"")
    endif()
    if(EXECUTABLE_NAME STREQUAL "ut_key_file" AND (CRYPTO_LIBGCRYPT OR CRYPTO_OPENSSL) AND SA_INTERNAL AND MC_INTERNAL)
        target_compile_definitions(${EXECUTABLE_NAME} PRIVATE CRYPTO_TEST_KEY_FILE_FRAMES)
    endif()
    if(EXECUTABLE_NAME STREQUAL "ut_wolf_tag_bounds")
        target_compile_definitions(${EXECUTABLE_NAME} PRIVATE CRYPTO_TEST_WOLFSSL)
    endif()
    target_sources(${EXECUTABLE_NAME} PRIVATE core/shared_util.c)
    target_link_libraries(${EXECUTABLE_NAME} LINK_PUBLIC crypto)
    if(MULTITHREADED AND EXECUTABLE_NAME STREQUAL "ut_tc_apply")
        target_compile_definitions(${EXECUTABLE_NAME} PRIVATE CRYPTO_MULTITHREADED)
        target_link_libraries(${EXECUTABLE_NAME} LINK_PUBLIC Threads::Threads)
    endif()
    # endif()

    # if(TEST_ENC AND ${EXECUTABLE_NAME} STREQUAL et_dt_validation)
    #     target_link_libraries(${EXECUTABLE_NAME} PUBLIC ${Python3_LIBRARIES}) 
    #     target_include_directories(${EXECUTABLE_NAME} PUBLIC ${Python3_INCLUDE_DIRS}) 
    #     find_library(${Python3_LIBRARIES} pycryptodome)
    # endif()

    add_custom_command(TARGET ${EXECUTABLE_NAME} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:${EXECUTABLE_NAME}> ${PROJECT_BINARY_DIR}/bin/${EXECUTABLE_NAME}
            COMMAND ${CMAKE_COMMAND} -E remove $<TARGET_FILE:${EXECUTABLE_NAME}>
            COMMENT "Created ${PROJECT_BINARY_DIR}/bin/${EXECUTABLE_NAME}"
            )
endforeach(SOURCE_PATH ${UNIT_FILES}) 

if(${KMC_MDB_RH} OR ${KMC_MDB_DB})
    file( GLOB KMC_FILES kmc/*.c)
    foreach(SOURCE_PATH ${KMC_FILES})
        get_filename_component(EXECUTABLE_NAME ${SOURCE_PATH} NAME_WE)

        add_executable(${EXECUTABLE_NAME} ${SOURCE_PATH}) 
        target_sources(${EXECUTABLE_NAME} PRIVATE core/shared_util.c)
        target_link_libraries(${EXECUTABLE_NAME} LINK_PUBLIC crypto)

        add_custom_command(TARGET ${EXECUTABLE_NAME} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:${EXECUTABLE_NAME}> ${PROJECT_BINARY_DIR}/bin/${EXECUTABLE_NAME}
                COMMAND ${CMAKE_COMMAND} -E remove $<TARGET_FILE:${EXECUTABLE_NAME}>
                COMMENT "Created ${PROJECT_BINARY_DIR}/bin/${EXECUTABLE_NAME}"
                )
    endforeach(SOURCE_PATH ${KMC_FILES}) 
endif()

target_include_directories (crypto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

set(OBJECT_DIR ${PROJECT_BINARY_DIR}/src/CMakeFiles/crypto.dir/core)

if(${CODECOV})
    # Create the gcov target. Run coverage tests with 'make gcov'
    add_custom_target(gcov
        COMMAND mkdir -p coverage
        COMMAND ${CMAKE_MAKE_PROGRAM} test
        WORKING_DIRECTORY ${PROJECT_BINARY_DIR}
        )
    add_custom_command(TARGET gcov POST_BUILD
        COMMAND echo "=================== GCOV ===================="
        #COMMAND gcov -b -o ${OBJECT_DIR} crypto_aos.c.gnco crypto_config.c.gnco crypto_key_mgmt.c.gnco crypto_mc.c.gnco crypto_print.c.gnco crypto_tc.c.gnco crypto_tm.c.gnco crypto_user.c.gnco crypto.c.gnco sa_routine_inmemory.template.c.gnco sa_routine.c.gnco
        COMMAND gcov -b -o ${OBJECT_DIR} crypto_aos.c.gnco crypto_config.c.gnco crypto_key_mgmt.c.gnco crypto_mc.c.gnco crypto_tc.c.gnco crypto_tm.c.gnco crypto_user.c.gnco crypto.c.gnco sa_routine_inmemory.template.c.gnco 
        # | grep -A 5 "Adder.cpp" > CoverageSummary.tmp
        #COMMAND cat CoverageSummary.tmp
        #COMMAND echo "-- Coverage files have been output to ${PROJECT_BINARY_DIR}/coverage"
        #COMMAND lcov -c --directory ${OBJECT_DIR} --output-file ${PROJECT_BINARY_DIR}/coverage/results.info
        #COMMAND genhtml ${PROJECT_BINARY_DIR}/coverage/results.info --output-directory ${PROJECT_BINARY_DIR}/coverage/results
        WORKING_DIRECTORY ${PROJECT_BINARY_DIR}/coverage
        )
    #add_dependencies(gcov ut_tc_apply)
    # Make sure to clean up the coverage folder
    #set_property(DIRECTORY APPEND PROPERTY ADDITIONAL_MAKE_CLEAN_FILES coverage)

    # Create the gcov-clean target. This cleans the build as well as generated 
    # .gcda and .gcno files.
    #add_custom_target(scrub
    #COMMAND ${CMAKE_MAKE_PROGRAM} clean
    #COMMAND rm -f ${OBJECT_DIR}/*.gcno
    #COMMAND rm -f ${OBJECT_DIR}/*.gcda
    #WORKING_DIRECTORY ${PROJECT_BINARY_DIR}
    #)
endif(${CODECOV})
